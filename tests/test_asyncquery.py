# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

import asyncio
import os
import socket
import ssl
import time
import unittest
from unittest.mock import Mock, patch

import dns.asyncquery
import dns.exception
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype


class TimeoutConfigTests(unittest.TestCase):
    def test_default_values(self):
        """Test default timeout values"""
        config = dns.asyncquery.TimeoutConfig()
        self.assertEqual(config.connect_timeout, 5.0)
        self.assertEqual(config.read_timeout, 10.0)
        self.assertEqual(config.total_timeout, 30.0)

    def test_custom_values(self):
        """Test custom timeout values"""
        config = dns.asyncquery.TimeoutConfig(1.0, 2.0, 3.0)
        self.assertEqual(config.connect_timeout, 1.0)
        self.assertEqual(config.read_timeout, 2.0)
        self.assertEqual(config.total_timeout, 3.0)

    @patch.dict(os.environ, {
        'DNS_CONNECT_TIMEOUT': '2.5',
        'DNS_READ_TIMEOUT': '5.5',
        'DNS_TOTAL_TIMEOUT': '15.5'
    })
    def test_environment_variables(self):
        """Test timeout configuration from environment variables"""
        config = dns.asyncquery.TimeoutConfig()
        self.assertEqual(config.connect_timeout, 2.5)
        self.assertEqual(config.read_timeout, 5.5)
        self.assertEqual(config.total_timeout, 15.5)

    @patch.dict(os.environ, {
        'DNS_CONNECT_TIMEOUT': 'invalid',
        'DNS_READ_TIMEOUT': '10',
        'DNS_TOTAL_TIMEOUT': '30'
    })
    def test_invalid_environment_variables(self):
        """Test handling of invalid environment variable values"""
        config = dns.asyncquery.TimeoutConfig()
        # Invalid values should fall back to defaults
        self.assertEqual(config.connect_timeout, 5.0)
        self.assertEqual(config.read_timeout, 10.0)
        self.assertEqual(config.total_timeout, 30.0)


class TimeoutExceptionsTests(unittest.TestCase):
    def test_exception_hierarchy(self):
        """Test that timeout exceptions inherit from base Timeout exception"""
        self.assertTrue(issubclass(dns.asyncquery.ConnectTimeout, dns.exception.Timeout))
        self.assertTrue(issubclass(dns.asyncquery.ReadTimeout, dns.exception.Timeout))
        self.assertTrue(issubclass(dns.asyncquery.TotalTimeout, dns.exception.Timeout))

    def test_exception_messages(self):
        """Test timeout exception messages"""
        conn_exc = dns.asyncquery.ConnectTimeout(timeout=5.0, address='8.8.8.8:53', protocol='udp')
        self.assertEqual(str(conn_exc), "Connect timeout to 8.8.8.8:53 (udp) after 5.0 seconds")

        read_exc = dns.asyncquery.ReadTimeout(timeout=10.0, address='8.8.8.8:53', protocol='tcp')
        self.assertEqual(str(read_exc), "Read timeout from 8.8.8.8:53 (tcp) after 10.0 seconds")

        total_exc = dns.asyncquery.TotalTimeout(timeout=30.0, address='8.8.8.8:53', protocol='https')
        self.assertEqual(str(total_exc), "Total query timeout to 8.8.8.8:53 (https) after 30.0 seconds")


class CancelCallbackTests(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_callback_called_on_success(self):
        """Test that cancel callback is called when query succeeds"""
        callback = Mock()

        # Create a simple DNS query
        q = dns.message.make_query('example.com', dns.rdatatype.A)

        # Mock the UDP send/receive to avoid network calls
        with patch('dns.asyncquery._udp_socket') as mock_socket:
            mock_socket.return_value.__aenter__.return_value.recvfrom.return_value = (b'\x00\x01\x81\x80' + b'\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22', ('8.8.8.8', 53))

            await dns.asyncquery.udp(q, '8.8.8.8', cancel_callback=callback)
            callback.assert_called_once()

    async def test_cancel_callback_called_on_timeout(self):
        """Test that cancel callback is called when query times out"""
        callback = Mock()

        # Create a simple DNS query
        q = dns.message.make_query('example.com', dns.rdatatype.A)

        # Mock the UDP send/receive to hang
        with patch('dns.asyncquery._udp_socket') as mock_socket:
            mock_socket.return_value.__aenter__.return_value.recvfrom.side_effect = asyncio.TimeoutError()

            with self.assertRaises(dns.exception.Timeout):
                await dns.asyncquery.udp(q, '8.8.8.8', timeout=0.1, cancel_callback=callback)
            callback.assert_called_once()


class UDPRetryTests(unittest.IsolatedAsyncioTestCase):
    async def test_udp_auto_retry(self):
        """Test that UDP queries automatically retry on timeout"""
        q = dns.message.make_query('example.com', dns.rdatatype.A)

        # Mock the UDP socket to fail once then succeed
        call_count = 0

        def mock_recvfrom():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise asyncio.TimeoutError()
            else:
                return (b'\x00\x01\x81\x80' + b'\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22', ('8.8.8.8', 53))

        with patch('dns.asyncquery._udp_socket') as mock_socket:
            mock_socket.return_value.__aenter__.return_value.recvfrom.side_effect = mock_recvfrom

            response = await dns.asyncquery.udp(q, '8.8.8.8', timeout=0.1, retry_count=1)
            self.assertEqual(call_count, 2)
            self.assertEqual(response.rcode(), dns.rcode.NOERROR)

    async def test_udp_max_retries(self):
        """Test that UDP queries stop retrying after max retries"""
        q = dns.message.make_query('example.com', dns.rdatatype.A)

        # Mock the UDP socket to always fail
        call_count = 0

        def mock_recvfrom():
            nonlocal call_count
            call_count += 1
            raise asyncio.TimeoutError()

        with patch('dns.asyncquery._udp_socket') as mock_socket:
            mock_socket.return_value.__aenter__.return_value.recvfrom.side_effect = mock_recvfrom

            with self.assertRaises(dns.exception.Timeout):
                await dns.asyncquery.udp(q, '8.8.8.8', timeout=0.1, retry_count=2)
            self.assertEqual(call_count, 3)  # Initial + 2 retries


class ExceptionConversionTests(unittest.IsolatedAsyncioTestCase):
    async def test_connection_error_conversion(self):
        """Test that ConnectionError is converted to dnspython DNSException"""
        q = dns.message.make_query('example.com', dns.rdatatype.A)

        with patch('dns.asyncquery._udp_socket') as mock_socket:
            mock_socket.return_value.__aenter__.side_effect = ConnectionRefusedError()

            with self.assertRaises(dns.exception.DNSException) as cm:
                await dns.asyncquery.udp(q, '8.8.8.8')
            self.assertIn('UDP query failed', str(cm.exception))

    async def test_ssl_error_conversion(self):
        """Test that SSLError is converted to dnspython DNSException"""
        if not dns.query.ssl:
            self.skipTest("SSL not available")

        q = dns.message.make_query('example.com', dns.rdatatype.A)

        with patch('dns.asyncquery.tcp') as mock_tcp:
            mock_tcp.side_effect = ssl.SSLError()

            with self.assertRaises(dns.exception.DNSException) as cm:
                await dns.asyncquery.tls(q, '8.8.8.8')
            self.assertIn('TLS SSL error', str(cm.exception))


if __name__ == '__main__':
    unittest.main()