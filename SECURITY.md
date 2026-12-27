# Security

## Reporting a vulnerability

Please email **security@pantechdynamics.com** with a description, the steps to reproduce, and the version (`pantech-tunnel version`). Do not open a public issue. We acknowledge reports within two working days and keep you informed until it is fixed.

To report a tunnel that is used for phishing, malware or other abuse, email **abuse@pantechdynamics.com** with its address.

## Supported versions

Security fixes go into the latest release. Update the client with the newest release from this repository.

## What the programs do to stay safe

- The client talks only to the Pantech API over HTTPS (it refuses plain HTTP except to a loopback address) and never follows a redirect, so its credential cannot be sent elsewhere.
- The client verifies each edge's certificate with the system's trusted roots before sending its credential.
- The credential file is readable only by its owner, and the client refuses a file other users can read.
- The edge authenticates to the Pantech API by signing each request with its token (HMAC-SHA256 over the time, method, path and body); the token itself never crosses the network and a request more than five minutes old is refused.
- The edge serves only host names the Pantech API authorized, forwards only to its own loopback tunnel server, replaces visitors' forwarding headers, limits requests per tunnel and per visitor, and caps the connections one address can hold open on each public port.
