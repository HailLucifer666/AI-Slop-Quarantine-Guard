"""MUTATION of `sdk-invented-method-kwarg`: a declared method kwarg, so silence."""

from demo_sdk import Client

client = Client(api_key="sk-test")


def ask():
    return client.messages.create(model="demo", temperature=0.2)
