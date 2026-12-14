"""The test suite. Importing it makes every real socket of the test process refuse a non-loopback bind."""

from tests import loopback

loopback.install()
