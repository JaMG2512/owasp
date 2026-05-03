# Vulnerable version
import requests

url = input("Enter URL: ")
response = requests.get(url)
print(response.text)

# Secure version
from urllib.parse import urlparse
import ipaddress
import socket

ALLOWED_HOSTS = {"example.com", "api.example.com"}

def is_safe_url(url):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return False

    if parsed.hostname not in ALLOWED_HOSTS:
        return False

    ip = ipaddress.ip_address(socket.gethostbyname(parsed.hostname))

    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return False

    return True

safe_url = input("Enter URL: ")

if not is_safe_url(safe_url):
    raise ValueError("Blocked unsafe URL")

safe_response = requests.get(safe_url, timeout=5, allow_redirects=False)
print(safe_response.text)
