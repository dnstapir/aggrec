from enum import Enum

from mongoengine import DateTimeField, DictField, Document, EnumField, IntField, StringField


class AggregateType(Enum):
    HISTOGRAM = "histogram"
    VECTOR = "vector"
    TEST = "test"


class AggregateMetadata(Document):
    meta = {
        "collection": "aggregates",
        "indexes": [
            {"fields": ["creator"]},
            {"fields": ["pending_expire"], "expireAfterSeconds": 0},
        ],
    }

    creator = StringField()

    aggregate_type = EnumField(AggregateType)

    http_remote_host = StringField()
    http_remote_port = IntField()

    http_headers = DictField()

    content_type = StringField()
    content_length = IntField()
    content_digest = StringField(unique=True, sparse=True)

    s3_bucket = StringField()
    s3_object_key = StringField()

    aggregate_interval_start = DateTimeField()
    aggregate_interval_duration = IntField()

    pending_expire = DateTimeField()
