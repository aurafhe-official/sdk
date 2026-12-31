"""Run after installing the samples extra. Only the public calls run by default."""
from aura_sdk import Client, sample, status


def integrate(provider, token=None):
    client = Client(token)
    client.check_provider(provider)
    return client.evaluate


if __name__ == '__main__':
    print(status())
    receipt = sample('borrow-excess')
    if receipt['decision'] or receipt['settled']:
        raise RuntimeError('Unexpected reference result')
    print(receipt)
