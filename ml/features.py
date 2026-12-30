"""One ordered input vector for training and serving. No envelope fields."""
from math import isfinite

from google.protobuf.descriptor_pb2 import FieldDescriptorProto
from nids.v1 import predict_pb2 as pb

VERSION = 2
BLOCKS = (("features", pb.FlowFeatures), ("window", pb.WindowFeatures))
FIELDS = [(name, field) for name, message in BLOCKS
          for field in sorted(message.DESCRIPTOR.fields, key=lambda x: x.number)]
NAMES = [field.name for _, field in FIELDS]


def schema():
    return [{"name": f.name, "type": FieldDescriptorProto.Type.Name(f.type).removeprefix("TYPE_").lower()}
            for _, f in FIELDS]


def vector(interval, version):
    if version != VERSION:
        raise ValueError(f"unsupported feature version {version}")
    values = []
    for block, field in FIELDS:
        group = getattr(interval, block)
        if not group.HasField(field.name):
            raise ValueError(f"missing feature {field.name}")
        value = getattr(group, field.name)
        if not isfinite(value) or value < 0:
            raise ValueError(f"invalid feature {field.name}")
        values.append(value)
    return values
