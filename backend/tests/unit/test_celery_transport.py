"""Catch broker-client incompatibilities before the worker reaches deployment."""
from kombu.transport import get_transport_cls


def test_redis_transport_can_construct_its_installed_client():
    transport = get_transport_cls("redis")
    channel = transport.Channel.__new__(transport.Channel)
    channel.global_keyprefix = ""
    # Exercise Kombu's real version gate without connecting to a live broker.
    client = channel._get_client().from_url("redis://localhost:6379/15")
    try:
        assert client.connection_pool.connection_kwargs["db"] == 15
    finally:
        client.close()
