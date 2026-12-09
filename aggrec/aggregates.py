import asyncio
import base64
import hashlib
import json
import logging
import re
import uuid
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, suppress
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from urllib.parse import urljoin

import bson
import pymongo
from aiobotocore.response import AioStreamingBody
from botocore.exceptions import ClientError
from bson.objectid import ObjectId
from fastapi import APIRouter, Header, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from mongoengine import NotUniqueError
from opentelemetry import metrics, trace
from starlette.types import Receive, Scope, Send

from aggrec.helpers import RequestVerifier

from .db_models import AggregateMetadata
from .helpers import parse_iso8601_interval, rfc_3339_datetime_now
from .models import AggregateContentType, AggregateMetadataResponse, AggregateType
from .settings import Settings

logger = logging.getLogger(__name__)


tracer = trace.get_tracer("aggrec.tracer")
meter = metrics.get_meter("aggrec.meter")

aggregates_counter = meter.create_counter(
    "aggregates.counter",
    description="The number of aggregates stored",
)

aggregates_by_creator_counter = meter.create_counter(
    "aggregates.counter_by_creator",
    description="The number of aggregates per creator",
)

aggregates_duplicates_counter = meter.create_counter(
    "aggregates.duplicates_counter",
    description="The number of duplicate aggregates received",
)

aggregates_mqtt_messages = meter.create_counter(
    "aggregates.mqtt.messages",
    description="The number of MQTT messages enqueued",
)

aggregates_nats_messages = meter.create_counter(
    "aggregates.nats.messages",
    description="The number of NATS messages enqueued",
)

aggregates_mqtt_queue_drops = meter.create_counter(
    "aggregates.mqtt.queue_drops",
    description="MQTT messages dropped due to full queue",
)

aggregates_nats_queue_drops = meter.create_counter(
    "aggregates.nats.queue_drops",
    description="NATS messages dropped due to full queue",
)

METADATA_HTTP_HEADERS = {
    "User-Agent",
    "Content-Length",
    "Content-Type",
    "Content-Digest",
    "Content-Encoding",
    "Signature",
    "Signature-Input",
}

EVENT_HTTP_HEADERS = {
    "User-Agent",
}

S3_STREAM_CHUNK_SIZE = 64 * 1024  # 64 KB

REQUIRED_SIGNED_COMPONENTS: set[str] = {"content-length", "content-type", "content-digest"}

# TODO: Add aggregate-interval to the list of conditional signed components once EDM has been updated
CONDITIONAL_SIGNED_COMPONENTS: set[str] = {"content-encoding"}

router = APIRouter()


def get_http_headers(request: Request, covered_components_headers: list[str]) -> dict[str, str]:
    """Get dictionary of relevant metadata HTTP headers"""

    relevant_headers: set[str] = {header.lower() for header in METADATA_HTTP_HEADERS}

    for header in covered_components_headers:
        if match := re.match(r"^\"([^@].+)\"$", header):
            relevant_headers.add(match.group(1))

    res = {}
    for header in relevant_headers:
        if value := request.headers.get(header):
            res[header] = value
    return res


def get_aggregate_location(aggregate_id: ObjectId) -> str:
    """Get aggregate location"""
    return f"/api/v1/aggregates/{aggregate_id}"


def get_new_aggregate_event_message(metadata: AggregateMetadata, settings: Settings) -> dict[str, Any]:
    """Get new aggregate event message"""
    return {
        "$schema": "https://schema.dnstapir.se/v1/new_aggregate",
        "version": 1,
        "message_id": str(uuid.uuid4()),
        "timestamp": rfc_3339_datetime_now(),
        "type": "new_aggregate",
        "aggregate_id": str(metadata.id),
        "aggregate_type": metadata.aggregate_type.value,
        "created": metadata.id.generation_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "creator": str(metadata.creator),
        "http_headers": {k: v for k, v in metadata.http_headers.items() if k in EVENT_HTTP_HEADERS},
        **({"http_remote_host": metadata.http_remote_host} if metadata.http_remote_host else {}),
        **({"http_remote_port": metadata.http_remote_port} if metadata.http_remote_port else {}),
        "metadata_location": urljoin(
            str(settings.metadata_base_url),
            f"/api/v1/aggregates/{metadata.id}",
        ),
        "content_location": urljoin(
            str(settings.metadata_base_url),
            f"/api/v1/aggregates/{metadata.id}/payload",
        ),
        "s3_bucket": metadata.s3_bucket,
        "s3_object_key": metadata.s3_object_key,
        **(
            {
                "aggregate_interval_start": metadata.aggregate_interval_start.astimezone(tz=UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
                "aggregate_interval_duration": metadata.aggregate_interval_duration,
            }
            if metadata.aggregate_interval_start and metadata.aggregate_interval_duration
            else {}
        ),
    }


def get_s3_object_key(metadata: AggregateMetadata) -> str:
    """Get S3 object key from metadata"""
    dt = metadata.id.generation_time
    dt = dt.astimezone(tz=UTC)
    fields_dict = {
        "type": metadata.aggregate_type.name.lower(),
        "year": f"{dt.year:04}",
        "month": f"{dt.month:02}",
        "day": f"{dt.day:02}",
        "hour": f"{dt.hour:02}",
        "minute": f"{dt.minute:02}",
        "second": f"{dt.second:02}",
        "creator": metadata.creator,
        "id": metadata.id,
    }
    fields_list = [f"{k}={v}" for k, v in fields_dict.items() if v is not None]
    return "/".join(fields_list)


def get_s3_object_metadata(metadata: AggregateMetadata) -> dict[str, Any]:
    """Get S3 object metadata from metadata"""
    return {
        "aggregate-id": str(metadata.id),
        "aggregate-type": metadata.aggregate_type.value,
        "created": metadata.id.generation_time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "creator": str(metadata.creator),
        **(
            {
                "interval-start": metadata.aggregate_interval_start.astimezone(tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "interval-duration": str(metadata.aggregate_interval_duration),
            }
            if metadata.aggregate_interval_start and metadata.aggregate_interval_duration
            else {}
        ),
    }


class S3StreamingResponse(StreamingResponse):
    """StreamingResponse that releases S3 resources even if the body is never iterated,
    and aborts the stream if any single read from S3 stalls for longer than timeout."""

    def __init__(self, *args: Any, exit_stack: AsyncExitStack, timeout: float | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.exit_stack = exit_stack
        if timeout is not None:
            self.timeout = timeout
            self.body_iterator = self._iter_with_timeout(self.body_iterator)

    async def _iter_with_timeout(self, chunks: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
        while True:
            try:
                async with asyncio.timeout(self.timeout):
                    chunk = await anext(chunks)
            except StopAsyncIteration:
                return
            except TimeoutError:
                logger.error(
                    "S3 read timed out while streaming payload",
                    extra={"aggrec_event": "s3_read_timeout"},
                )
                raise
            yield chunk

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            await self.exit_stack.aclose()


@router.post(
    "/api/v1/aggregate/{aggregate_type}",
    status_code=201,
    responses={
        201: {
            "description": "Aggregate created",
            "content": None,
            "headers": {
                "location": {
                    "description": "Aggregate URL",
                    "schema": {"type": "string", "format": "uri"},
                },
            },
        },
        409: {
            "description": "Conflict: Identical aggregate pending",
            "content": None,
        },
    },
    tags=["client"],
)
async def create_aggregate(
    aggregate_type: AggregateType,
    content_type: Annotated[AggregateContentType, Header()],
    aggregate_interval: Annotated[
        str | None,
        Header(
            description="Aggregate window as an ISO 8601 time interval (start and duration)",
            example="1984-01-01T12:00:00Z/PT1M",
        ),
    ],
    content_digest: Annotated[
        str,
        Header(title="RFC 9530 Digest"),
    ],
    content_length: Annotated[
        int,
        Header(title="RFC 9112 Content Length"),
    ],
    signature: Annotated[
        str,
        Header(
            title="RFC 9421 Signature",
            description="""
The following HTTP headers MUST be signed:

- Content-Length
- Content-Type
- Content-Digest
- Content-Encoding (if present)

Derived components MUST NOT be included in the signature input.
""",
        ),
    ],
    signature_input: Annotated[
        str,
        Header(title="RFC 9421 Signature Input"),
    ],
    request: Request,
):
    span = trace.get_current_span()

    required_signed_components = REQUIRED_SIGNED_COMPONENTS | {
        h for h in CONDITIONAL_SIGNED_COMPONENTS if h in request.headers
    }

    max_content_length = request.app.settings.http.max_content_length

    if max_content_length is not None and content_length > max_content_length:
        logger.warning(
            f"Header content length ({content_length}) exceeds the maximum allowed ({max_content_length})",
            extra={
                "aggrec_event": "http_content_length_exceeded",
                "http_content_length": content_length,
            },
        )
        raise HTTPException(
            status.HTTP_413_CONTENT_TOO_LARGE,
            f"Header content length ({content_length}) exceeds the maximum allowed",
        )

    with tracer.start_as_current_span("http_request_verifier"):
        http_request_verifier = RequestVerifier(
            default_algorithm=request.app.settings.http.default_signature_algorithm,
            accepted_algorithms=request.app.settings.http.signature_algorithms,
            key_resolver=request.app.key_resolver,
            require_components=required_signed_components,
            max_content_length=max_content_length,
        )
        request_verifier_result, verified_content = await http_request_verifier.verify(request)

    actual_content_length = len(verified_content)
    if actual_content_length != content_length:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            f"Content-Length header ({content_length}) does not match actual content length ({actual_content_length})",
        )

    creator = request_verifier_result.parameters.get("keyid")
    if not creator:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Creator missing in signature parameters")

    logger_extra: dict[str, str] = {"aggregate_creator": creator}

    logger.info(
        "Create aggregate request by keyid=%s",
        creator,
        extra={**logger_extra, "aggrec_event": "create_aggregate_request"},
    )

    http_headers = get_http_headers(request, request_verifier_result.covered_components.keys())

    aggregate_id = ObjectId()
    metadata_location = get_aggregate_location(aggregate_id)

    logger_extra["aggregate_id"] = str(aggregate_id)

    span.set_attribute("aggregate.id", str(aggregate_id))
    span.set_attribute("aggregate.type", aggregate_type.value)
    span.set_attribute("aggregate.creator", creator)

    s3_bucket = request.app.settings.s3.get_bucket_name()

    if aggregate_interval:
        try:
            aggregate_interval_start, aggregate_interval_timedelta = parse_iso8601_interval(aggregate_interval)
            aggregate_interval_duration = aggregate_interval_timedelta.total_seconds()
        except ValueError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "Invalid Aggregate-Interval: must be an ISO 8601 time interval (e.g., '2024-01-01T12:00:00Z/PT1M')",
            ) from exc
    else:
        aggregate_interval_start = None
        aggregate_interval_duration = None

    metadata = AggregateMetadata(
        id=aggregate_id,
        aggregate_type=aggregate_type,
        aggregate_interval_start=aggregate_interval_start,
        aggregate_interval_duration=aggregate_interval_duration,
        creator=creator,
        http_headers=http_headers,
        http_remote_host=request.client.host if request.client and request.client.host else None,
        http_remote_port=request.client.port if request.client and request.client.port else None,
        content_type=content_type,
        content_digest=content_digest,
        s3_bucket=s3_bucket,
    )

    metadata.content_length = actual_content_length
    metadata.s3_object_key = get_s3_object_key(metadata)
    metadata.pending_expire = datetime.now(tz=UTC) + timedelta(seconds=request.app.settings.mongodb.pending_timeout)

    content_checksum_sha256 = base64.b64encode(hashlib.sha256(verified_content).digest()).decode()

    s3_object_metadata = get_s3_object_metadata(metadata)
    logger.debug("S3 object metadata: %s", s3_object_metadata)

    with tracer.start_as_current_span("mongodb.insert"):
        try:
            with pymongo.timeout(request.app.settings.mongodb.timeout):
                metadata.save()
            logger.info(
                "Metadata saved: %s",
                metadata.id,
                extra={
                    **logger_extra,
                    "aggrec_event": "metadata_saved",
                },
            )
        # extra={**logger_extra, "aggrec_event": "create_aggregate_request"},
        except NotUniqueError:
            if existing_metadata := AggregateMetadata.objects(content_digest=content_digest).first():
                if existing_metadata.pending_expire:
                    # If the existing metadata is still pending, we should not accept a new request for it.
                    logger.warning(
                        "Received request for pending aggregate from %s",
                        creator,
                        extra={
                            **logger_extra,
                            "aggregate_id": str(existing_metadata.id),
                            "aggrec_event": "metadata_pending",
                        },
                    )
                    return Response(status_code=status.HTTP_409_CONFLICT)

                else:
                    # If the existing metadata is not pending, it means we have already seen this aggregate before.
                    logger.info(
                        "Received duplicate aggregate from %s",
                        creator,
                        extra={
                            **logger_extra,
                            "aggregate_id": str(existing_metadata.id),
                            "aggrec_event": "metadata_duplicate_aggregate",
                        },
                    )
                    aggregates_duplicates_counter.add(1, {"aggregate_type": aggregate_type.value})
                    metadata_location = get_aggregate_location(existing_metadata.id)
                    return Response(status_code=status.HTTP_201_CREATED, headers={"Location": metadata_location})
            else:
                logger.error(
                    "Inconsistent metadata state",
                    extra={**logger_extra, "aggrec_event": "inconsistent_metadata_state"},
                )
                return Response(
                    status_code=status.HTTP_409_CONFLICT,
                    content="Inconsistent metadata",
                )
        except Exception as exc:
            logger.error(
                "Failed to save metadata %s",
                metadata.id,
                extra={**logger_extra, "aggrec_event": "metadata_save_failed"},
                exc_info=exc,
            )
            raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "Database error") from exc

    with tracer.start_as_current_span("s3.put_object"):
        async with request.app.get_s3_client() as s3_client:
            if request.app.settings.s3.create_bucket:
                with suppress(Exception):
                    await s3_client.create_bucket(Bucket=s3_bucket)

            try:
                async with asyncio.timeout(request.app.settings.s3.timeout):
                    await s3_client.put_object(
                        Bucket=s3_bucket,
                        Key=metadata.s3_object_key,
                        Metadata=s3_object_metadata,
                        ContentType=content_type,
                        ContentLength=metadata.content_length,
                        ChecksumSHA256=content_checksum_sha256,
                        Body=verified_content,
                    )
            except TimeoutError as exc:
                logger.error(
                    "S3 operation timed out, deleting metadata %s",
                    metadata.id,
                    extra={**logger_extra, "aggrec_event": "s3_timeout"},
                    exc_info=exc,
                )
                metadata.delete()
                raise HTTPException(status.HTTP_504_GATEWAY_TIMEOUT, "S3 timeout") from exc
            except Exception as exc:
                logger.error(
                    "Failed to create object, deleting metadata %s",
                    metadata.id,
                    extra={**logger_extra, "aggrec_event": "s3_create_failed"},
                    exc_info=exc,
                )
                metadata.delete()
                raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "S3 error") from exc

            logger.info(
                "Object created: %s",
                metadata.s3_object_key,
                extra={**logger_extra, "aggrec_event": "s3_object_created"},
            )

        # Finalize metadata by clearing pending expire
        metadata.pending_expire = None
        with pymongo.timeout(request.app.settings.mongodb.timeout):
            metadata.save()

    aggregates_counter.add(1, {"aggregate_type": aggregate_type.value})
    if request.app.settings.features and request.app.settings.features.creator_metrics:
        aggregates_by_creator_counter.add(1, {"creator": metadata.creator})

    message_payload = json.dumps(get_new_aggregate_event_message(metadata, request.app.settings))

    if request.app.mqtt_new_aggregate_messages is not None:
        try:
            request.app.mqtt_new_aggregate_messages.put_nowait(message_payload)
            aggregates_mqtt_messages.add(1)
            logger.debug("New aggregate message added to MQTT queue")
        except asyncio.QueueFull:
            aggregates_mqtt_queue_drops.add(1)
            logger.warning(
                "MQTT queue full, message dropped",
                extra={"aggrec_event": "mqtt_queue_full"},
            )

    if request.app.nats_new_aggregate_messages is not None:
        try:
            request.app.nats_new_aggregate_messages.put_nowait(message_payload)
            aggregates_nats_messages.add(1)
            logger.debug("New aggregate message added to NATS queue")
        except asyncio.QueueFull:
            aggregates_nats_queue_drops.add(1)
            logger.warning(
                "NATS queue full, message dropped",
                extra={"aggrec_event": "nats_queue_full"},
            )

    return Response(status_code=status.HTTP_201_CREATED, headers={"Location": metadata_location})


@router.get(
    "/api/v1/aggregates/{aggregate_id}",
    responses={
        200: {"model": AggregateMetadataResponse},
        404: {},
    },
    tags=["backend"],
)
def get_aggregate_metadata(
    aggregate_id: str,
    request: Request,
) -> AggregateMetadataResponse:
    try:
        aggregate_object_id = ObjectId(aggregate_id)
    except bson.errors.InvalidId as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from exc

    if metadata := AggregateMetadata.objects(id=aggregate_object_id, pending_expire=None).first():
        return AggregateMetadataResponse.from_db_model(metadata, request.app.settings)

    raise HTTPException(status.HTTP_404_NOT_FOUND)


@router.get(
    "/api/v1/aggregates/{aggregate_id}/payload",
    responses={
        200: {
            "description": "Aggregate payload",
            "headers": {
                "link": {
                    "description": 'Linked resources (RFC 8288), rel="about" for metadata URL',
                    "schema": {"type": "string", "format": "uri"},
                },
            },
            "content": {
                "application/vnd.apache.parquet": {},
                "application/binary": {},
            },
        },
        404: {},
    },
    tags=["backend"],
)
async def get_aggregate_payload(
    aggregate_id: str,
    request: Request,
) -> StreamingResponse:
    try:
        aggregate_object_id = ObjectId(aggregate_id)
    except bson.errors.InvalidId as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND) from exc

    if metadata := AggregateMetadata.objects(id=aggregate_object_id, pending_expire=None).first():
        with tracer.start_as_current_span("s3.get_object"):
            # The S3 client must stay open until the body has been fully streamed,
            # so its lifetime is handed over to the response body iterator.
            exit_stack = AsyncExitStack()
            try:
                s3_client = await exit_stack.enter_async_context(request.app.get_s3_client())
                async with asyncio.timeout(request.app.settings.s3.timeout):
                    s3_obj = await s3_client.get_object(Bucket=metadata.s3_bucket, Key=metadata.s3_object_key)
                body: AioStreamingBody = s3_obj["Body"]
                # Callbacks run LIFO: body is closed before the S3 client
                exit_stack.push_async_callback(body.aclose)
            except ClientError as exc:
                await exit_stack.aclose()
                if error_code := exc.response.get("Error", {}).get("Code"):
                    if error_code == "NoSuchBucket":
                        logger.error("S3 bucket not found: %s", metadata.s3_bucket)
                        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR) from exc
                    if error_code == "NoSuchKey":
                        logger.error("S3 object not found: %s/%s", metadata.s3_bucket, metadata.s3_object_key)
                        raise HTTPException(status.HTTP_404_NOT_FOUND) from exc
                logger.error("Failed to get S3 object: %s", str(exc))
                raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "S3 error") from exc
            except BaseException:
                await exit_stack.aclose()
                raise

            s3_content_length = s3_obj["ContentLength"]
            if s3_content_length != metadata.content_length:
                await exit_stack.aclose()
                logger.error(
                    "S3 object content length mismatch: expected %s, got %s",
                    metadata.content_length,
                    s3_content_length,
                )
                raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, "S3 content length mismatch")

            metadata_location = get_aggregate_location(metadata.id)

            return S3StreamingResponse(
                content=body.iter_chunks(S3_STREAM_CHUNK_SIZE),
                exit_stack=exit_stack,
                timeout=request.app.settings.s3.chunk_timeout,
                media_type=metadata.content_type,
                headers={
                    "Link": f'{metadata_location}; rel="about"',
                    "Content-Length": str(s3_content_length),
                },
            )

    raise HTTPException(status.HTTP_404_NOT_FOUND)
