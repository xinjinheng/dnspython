#!/usr/bin/env python3
"""Test cases for asyncquery module with enhanced timeout control.

This file contains comprehensive tests for the enhanced timeout control and
exception handling functionality added to the dns.asyncquery module.
"""

import asyncio
import ssl
import time
import unittest
from unittest.mock import Mock, patch
import os

import dns.asyncquery
import dns.exception
import dns.message
import dns.rdatatype
import dns.rdataset
import dns.rdata
import dns.resolver


class TestTimeoutConfig(unittest.IsolatedAsyncioTestCase):
    """Test cases for TimeoutConfig class."""

    def test_default_values(self):
        """Test default timeout values."""
        config = dns.asyncquery.TimeoutConfig()
        self.assertEqual(config.connect_timeout, 5.0)
        self.assertEqual(config.read_timeout, 10.0)
        self.assertEqual(config.total_timeout, 30.0)

    @patch.dict('os.environ', {
        'DNS_CONNECT_TIMEOUT': '3',
        'DNS_READ_TIMEOUT': '8',
        'DNS_TOTAL_TIMEOUT': '20'
    })
    def test_environment_variables(self):
        """Test timeout configuration from environment variables."""
        config = dns.asyncquery.TimeoutConfig()
        self.assertEqual(config.connect_timeout, 3.0)
        self.assertEqual(config.read_timeout, 8.0)
        self.assertEqual(config.total_timeout, 20.0)

    def test_custom_values(self):
        """Test custom timeout values."""
        config = dns.asyncquery.TimeoutConfig(
            connect_timeout=4.0,
            read_timeout=9.0,
            total_timeout=25.0
        )
        self.assertEqual(config.connect_timeout, 4.0)
        self.assertEqual(config.read_timeout, 9.0)
        self.assertEqual(config.total_timeout, 25.0)


class TestTimeoutExceptions(unittest.IsolatedAsyncioTestCase):
    """Test cases for timeout exception classes."""

    def test_connect_timeout_exception(self):
        """Test ConnectTimeout exception."""
        exc = dns.asyncquery.ConnectTimeout(5.0, '8.8.8.8', 'udp')
        self.assertEqual(exc.timeout, 5.0)
        self.assertEqual(exc.where, '8.8.8.8')
        self.assertEqual(exc.protocol, 'udp')
        self.assertIsInstance(exc, dns.exception.Timeout)
        self.assertIn('Connect timeout', str(exc))

    def test_read_timeout_exception(self):
        """Test ReadTimeout exception."""
        exc = dns.asyncquery.ReadTimeout(10.0, '8.8.8.8', 'tcp')
        self.assertEqual(exc.timeout, 10.0)
        self.assertEqual(exc.where, '8.8.8.8')
        self.assertEqual(exc.protocol, 'tcp')
        self.assertIsInstance(exc, dns.exception.Timeout)
        self.assertIn('Read timeout', str(exc))

    def test_total_timeout_exception(self):
        """Test TotalTimeout exception."""
        exc = dns.asyncquery.TotalTimeout(30.0, '8.8.8.8', 'tls')
        self.assertEqual(exc.timeout, 30.0)
        self.assertEqual(exc.where, '8.8.8.8')
        self.assertEqual(exc.protocol, 'tls')
        self.assertIsInstance(exc, dns.exception.Timeout)
        self.assertIn('Total timeout', str(exc))


class TestUDPQueryTimeout(unittest.IsolatedAsyncioTestCase):
    """Test timeout control for UDP queries."""

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_udp_connect_timeout(self, mock_receive, mock_send):
        """Test UDP connection timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock send to raise timeout
        mock_send.side_effect = asyncio.TimeoutError()
        
        with self.assertRaises(dns.asyncquery.ConnectTimeout) as ctx:
            await dns.asyncquery.udp(q, '8.8.8.8', connect_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'udp')

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_udp_read_timeout(self, mock_receive, mock_send):
        """Test UDP read timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to raise timeout
        mock_receive.side_effect = asyncio.TimeoutError()
        
        with self.assertRaises(dns.asyncquery.ReadTimeout) as ctx:
            await dns.asyncquery.udp(q, '8.8.8.8', read_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'udp')

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_udp_total_timeout(self, mock_receive, mock_send):
        """Test UDP total timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock both send and receive to take time
        async def slow_send(*args, **kwargs):
            await asyncio.sleep(0.2)
        
        async def slow_receive(*args, **kwargs):
            await asyncio.sleep(0.2)
            return b''
        
        mock_send.side_effect = slow_send
        mock_receive.side_effect = slow_receive
        
        with self.assertRaises(dns.asyncquery.TotalTimeout) as ctx:
            await dns.asyncquery.udp(q, '8.8.8.8', total_timeout=0.3)
            
        self.assertEqual(ctx.exception.timeout, 0.3)
        self.assertEqual(ctx.exception.protocol, 'udp')

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_udp_retry_mechanism(self, mock_receive, mock_send):
        """Test UDP retry mechanism."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock first receive to timeout, second to succeed
        mock_receive.side_effect = [
            asyncio.TimeoutError(),
            b'\x00\x01\x81\x80...'  # Valid DNS response
        ]
        
        # Should retry once and succeed
        response = await dns.asyncquery.udp(q, '8.8.8.8', retry_count=1)
        self.assertIsInstance(response, dns.message.Message)
        self.assertEqual(mock_receive.call_count, 2)


class TestTCPQueryTimeout(unittest.IsolatedAsyncioTestCase):
    """Test timeout control for TCP queries."""

    @patch('dns.asyncquery._connect_tcp')
    @patch('dns.asyncquery.send_tcp')
    @patch('dns.asyncquery.receive_tcp')
    async def test_tcp_connect_timeout(self, mock_receive, mock_send, mock_connect):
        """Test TCP connection timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock connect to raise timeout
        mock_connect.side_effect = asyncio.TimeoutError()
        
        with self.assertRaises(dns.asyncquery.ConnectTimeout) as ctx:
            await dns.asyncquery.tcp(q, '8.8.8.8', connect_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'tcp')

    @patch('dns.asyncquery._connect_tcp')
    @patch('dns.asyncquery.send_tcp')
    @patch('dns.asyncquery.receive_tcp')
    async def test_tcp_read_timeout(self, mock_receive, mock_send, mock_connect):
        """Test TCP read timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to raise timeout
        mock_receive.side_effect = asyncio.TimeoutError()
        
        with self.assertRaises(dns.asyncquery.ReadTimeout) as ctx:
            await dns.asyncquery.tcp(q, '8.8.8.8', read_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'tcp')


class TestTLSQueryTimeout(unittest.IsolatedAsyncioTestCase):
    """Test timeout control for TLS queries."""

    @patch('dns.asyncquery._connect_tls')
    @patch('dns.asyncquery.send_tcp')
    @patch('dns.asyncquery.receive_tcp')
    async def test_tls_connect_timeout(self, mock_receive, mock_send, mock_connect):
        """Test TLS connection timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock connect to raise timeout
        mock_connect.side_effect = asyncio.TimeoutError()
        
        with self.assertRaises(dns.asyncquery.ConnectTimeout) as ctx:
            await dns.asyncquery.tls(q, '8.8.8.8', connect_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'tls')


class TestHTTPSQueryTimeout(unittest.IsolatedAsyncioTestCase):
    """Test timeout control for HTTPS queries."""

    @patch('dns.asyncquery._http3')
    @patch('httpx.AsyncClient')
    async def test_https_connect_timeout(self, mock_client, mock_http3):
        """Test HTTPS connection timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock client to raise timeout
        mock_response = Mock()
        mock_response.read.side_effect = asyncio.TimeoutError()
        mock_client.return_value.__aenter__.return_value.get.return_value = mock_response
        
        with self.assertRaises(dns.asyncquery.ConnectTimeout) as ctx:
            await dns.asyncquery.https(q, 'https://cloudflare-dns.com/dns-query', connect_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'https')


class TestQUICQueryTimeout(unittest.IsolatedAsyncioTestCase):
    """Test timeout control for QUIC queries."""

    @patch('dns.quic.factories_for_backend')
    async def test_quic_connect_timeout(self, mock_factories):
        """Test QUIC connection timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock factories to raise timeout
        mock_manager = Mock()
        mock_manager.connect.side_effect = asyncio.TimeoutError()
        mock_factory = Mock()
        mock_factory.return_value.__aenter__.return_value = mock_manager
        mock_factories.return_value = (mock_factory, mock_factory)
        
        with self.assertRaises(dns.asyncquery.ConnectTimeout) as ctx:
            await dns.asyncquery.quic(q, '8.8.8.8', connect_timeout=0.1)
            
        self.assertEqual(ctx.exception.timeout, 0.1)
        self.assertEqual(ctx.exception.protocol, 'quic')


class TestCancelCallback(unittest.IsolatedAsyncioTestCase):
    """Test cancel callback functionality."""

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_cancel_callback_on_timeout(self, mock_receive, mock_send):
        """Test cancel callback is called on timeout."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to timeout
        mock_receive.side_effect = asyncio.TimeoutError()
        
        # Create a cancel callback
        cancel_called = False
        def cancel_callback():
            nonlocal cancel_called
            cancel_called = True
        
        with self.assertRaises(dns.asyncquery.ReadTimeout):
            await dns.asyncquery.udp(q, '8.8.8.8', read_timeout=0.1, cancel_callback=cancel_callback)
            
        self.assertTrue(cancel_called)

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_cancel_callback_on_success(self, mock_receive, mock_send):
        """Test cancel callback is not called on success."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to return valid response
        mock_receive.return_value = b'\x00\x01\x81\x80...'
        
        # Create a cancel callback
        cancel_called = False
        def cancel_callback():
            nonlocal cancel_called
            cancel_called = True
        
        # Should succeed and not call cancel callback
        response = await dns.asyncquery.udp(q, '8.8.8.8', cancel_callback=cancel_callback)
        self.assertIsInstance(response, dns.message.Message)
        self.assertFalse(cancel_called)


class TestBackwardCompatibility(unittest.IsolatedAsyncioTestCase):
    """Test backward compatibility with old timeout parameter."""

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_backward_compatibility_timeout(self, mock_receive, mock_send):
        """Test that old timeout parameter still works."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to return valid response
        mock_receive.return_value = b'\x00\x01\x81\x80...'
        
        # Should work with old timeout parameter
        response = await dns.asyncquery.udp(q, '8.8.8.8', timeout=5.0)
        self.assertIsInstance(response, dns.message.Message)

    @patch('dns.asyncquery._send_udp')
    @patch('dns.asyncquery._receive_udp')
    async def test_kwargs_backward_compatibility(self, mock_receive, mock_send):
        """Test that timeout parameters can be passed via kwargs."""
        # Create a mock query
        q = dns.message.make_query('example.com', 'A')
        
        # Mock receive to return valid response
        mock_receive.return_value = b'\x00\x01\x81\x80...'
        
        # Should work with kwargs
        response = await dns.asyncquery.udp(q, '8.8.8.8', **{
            'connect_timeout': 3.0,
            'read_timeout': 8.0,
            'total_timeout': 20.0
        })
        self.assertIsInstance(response, dns.message.Message)


if __name__ == '__main__':
    unittest.main()
