"""Exercise Windows OpenSSL with both trusted and rejected TLS peers."""
import http.client
import ssl
import sys

assert sys.platform == 'win32' and __debug__
port = int(sys.argv[1])


def fetch(host, context=None):
    client = http.client.HTTPSConnection(host, port, timeout=4, context=context)
    try:
        client.request('GET', '/ntemu')
        response = client.getresponse()
        assert response.status == 200 and response.read() == b'ntemu HTTPS\n'
    finally:
        client.close()


fetch('localhost')
print('PASS verified HTTPS')
for host, context, expected in [('127.0.0.1', None, 64),
                                ('localhost', ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), 18)]:
    try:
        fetch(host, context)
    except ssl.SSLCertVerificationError as error:
        assert error.verify_code == expected, error
    else:
        raise AssertionError('accepted invalid TLS peer')
print('PASS hostname and trust rejection')
