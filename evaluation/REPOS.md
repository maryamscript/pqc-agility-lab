# The projects that were scanned

**50 open-source projects, 34,291 files, 14,066,061 lines of code**, 2,660 findings.

Lines include comments and blank lines. Each project is fixed at one commit, so anyone
can repeat the scan. The code was downloaded and read, never run. This file is written by
`list_repos.py`; the list itself is in `repos.json` and `repos_wide.json`.

## Never seen before the final test (18)

The accuracy numbers come from these.

| Project | What it is | Language | Commit | Files | Lines | Findings before | Findings now |
|---|---|---|---|---|---|---|---|
| [community.crypto](https://github.com/ansible-collections/community.crypto) | Certificate automation | Python | [`87be936`](https://github.com/ansible-collections/community.crypto/tree/87be9363f19d0b1396f2c89b76afb3cb4669d0d9) | 137 | 43,440 | 62 | 91 |
| [coturn](https://github.com/coturn/coturn) | Video call relay | C/C++ | [`ccfeaa5`](https://github.com/coturn/coturn/tree/ccfeaa5defcea78f1027420927c3f74a34e5fdf5) | 148 | 76,755 | 5 | 8 |
| [git](https://github.com/git/git) | Version control | C/C++ | [`dec13ab`](https://github.com/git/git/tree/dec13ab65fd1479d0d70a320aeac692fd289dcf2) | 995 | 453,228 | 0 | 0 |
| [google-auth](https://github.com/googleapis/google-auth-library-python) | Google login library | Python | [`2ea24b0`](https://github.com/googleapis/google-auth-library-python/tree/2ea24b03436765fa3cf279ce148482ff6332136b) | 192 | 58,386 | 14 | 37 |
| [josepy](https://github.com/certbot/josepy) | Web tokens for certificates | Python | [`02e6ea8`](https://github.com/certbot/josepy/tree/02e6ea87495d71059bdb43ea2901ed31b00d7d23) | 23 | 4,668 | 10 | 10 |
| [nmap](https://github.com/nmap/nmap) | Network scanner | C/C++ | [`690fc63`](https://github.com/nmap/nmap/tree/690fc637e4e232837432caa43e2b92abdd1786ee) | 910 | 462,717 | 40 | 96 |
| [pandas](https://github.com/pandas-dev/pandas) | Data analysis (no public-key cryptography expected) | Python | [`618119b`](https://github.com/pandas-dev/pandas/tree/618119b7d00fe2c4e6252c4fe4950bddf5eed6c7) | 1,577 | 777,890 | 0 | 0 |
| [pysaml2](https://github.com/IdentityPython/pysaml2) | Single sign-on | Python | [`2fb5b50`](https://github.com/IdentityPython/pysaml2/tree/2fb5b50ad348e31f4847252c80261b89ccd9f053) | 249 | 90,484 | 5 | 9 |
| [salt](https://github.com/saltstack/salt) | Server management | Python | [`e25996f`](https://github.com/saltstack/salt/tree/e25996f4fcc9b9639e6f518d04921b687a4d336e) | 3,304 | 1,160,072 | 121 | 180 |
| [securesystemslib](https://github.com/secure-systems-lab/securesystemslib) | Signing library | Python | [`9ca6334`](https://github.com/secure-systems-lab/securesystemslib/tree/9ca63342ea0f65b73ad00071347e59ba723789bb) | 58 | 11,125 | 25 | 33 |
| [sigstore-python](https://github.com/sigstore/sigstore-python) | Signs software releases | Python | [`26dfcbc`](https://github.com/sigstore/sigstore-python/tree/26dfcbc8f7a98f578170d9307cdc08ec7e248e7d) | 66 | 13,306 | 39 | 44 |
| [softhsm](https://github.com/softhsm/SoftHSMv2) | Software key store | C/C++ | [`ad79831`](https://github.com/softhsm/SoftHSMv2/tree/ad79831aee06c4c6bde13c3f14d9cc6c4913281f) | 559 | 134,448 | 65 | 97 |
| [squid](https://github.com/squid-cache/squid) | Web proxy | C/C++ | [`b357020`](https://github.com/squid-cache/squid/tree/b35702083ca4402c9a883e148969dc6be0485420) | 1,544 | 285,997 | 12 | 20 |
| [strongswan](https://github.com/strongswan/strongswan) | VPN | C/C++ | [`b969ce4`](https://github.com/strongswan/strongswan/tree/b969ce45d05c2905fa0d2fd53f0dead351dc72f7) | 2,390 | 640,023 | 38 | 106 |
| [stunnel](https://github.com/mtrojnar/stunnel) | Adds TLS to other programs | C/C++ | [`b611485`](https://github.com/mtrojnar/stunnel/tree/b611485e29e96e71404967fbaba1ecff15ff0c4c) | 64 | 36,138 | 10 | 25 |
| [twisted](https://github.com/twisted/twisted) | Networking framework | Python | [`29ac8f4`](https://github.com/twisted/twisted/tree/29ac8f4e85052173df812f27ad76d5229966e58a) | 1,117 | 398,865 | 75 | 92 |
| [unbound](https://github.com/NLnetLabs/unbound) | DNS server | C/C++ | [`590098f`](https://github.com/NLnetLabs/unbound/tree/590098ff82767b2216e1c267ec100aa4f5772830) | 323 | 208,041 | 19 | 29 |
| [yubico-piv-tool](https://github.com/Yubico/yubico-piv-tool) | Security key tool | C/C++ | [`c987afb`](https://github.com/Yubico/yubico-piv-tool/tree/c987afb892a565d210d5d674fa2e3300e19e14da) | 51 | 31,994 | 54 | 102 |
| **Together** | | | | 13,707 | 4,887,577 | 594 | 979 |

## Used to improve the scanner (32)

What it missed here was read, and new rules were written. Not used for the accuracy numbers.

| Project | What it is | Language | Commit | Files | Lines | Findings before | Findings now |
|---|---|---|---|---|---|---|---|
| [aiohttp](https://github.com/aio-libs/aiohttp) | Web client and server | Python | [`c1f2bb6`](https://github.com/aio-libs/aiohttp/tree/c1f2bb683a99a824c4752889db511b484d928f4e) | 175 | 108,550 | 0 | 2 |
| [asyncssh](https://github.com/ronf/asyncssh) | SSH library | Python | [`abf4719`](https://github.com/ronf/asyncssh/tree/abf4719fb08e552fe5029b4f103882b7757cdb7d) | 151 | 96,027 | 30 | 37 |
| [authlib](https://github.com/authlib/authlib) | Login and token library | Python | [`fad2222`](https://github.com/authlib/authlib/tree/fad2222c193c8efdbb39bc9c78dc2fbcc76b13f8) | 421 | 82,344 | 33 | 103 |
| [certbot](https://github.com/certbot/certbot) | Certificate client: an ordinary application that creates, loads and signs with keys | Python | [`95e7f39`](https://github.com/certbot/certbot/tree/95e7f398fffdfdbe606501255fb605d418e8a19d) | 366 | 75,378 | 29 | 58 |
| [curl](https://github.com/curl/curl) | Transfers files over the web; several TLS back ends | C/C++ | [`0c175a1`](https://github.com/curl/curl/tree/0c175a140aa5112f3fcc1a3a7b22d3fc8e981ff4) | 1,188 | 339,836 | 22 | 47 |
| [django](https://github.com/django/django) | Website framework | Python | [`bb4be85`](https://github.com/django/django/tree/bb4be85f88aa6535bcebf2cf2f7ea5661d8b45b5) | 2,942 | 533,905 | 0 | 1 |
| [freeradius](https://github.com/FreeRADIUS/freeradius-server) | Network login server | C/C++ | [`51b02f5`](https://github.com/FreeRADIUS/freeradius-server/tree/51b02f50418326721341e701918f4b13dacb625e) | 1,083 | 567,790 | 10 | 26 |
| [freerdp](https://github.com/FreeRDP/FreeRDP) | Remote desktop | C/C++ | [`8f9b706`](https://github.com/FreeRDP/FreeRDP/tree/8f9b706b36396b012128da5f82bdd4ef53b8a658) | 2,074 | 795,424 | 18 | 27 |
| [haproxy](https://github.com/haproxy/haproxy) | Load balancer | C/C++ | [`877fa5a`](https://github.com/haproxy/haproxy/tree/877fa5a8264106c3a51c8fa325277fd553d110ce) | 735 | 478,569 | 25 | 50 |
| [impacket](https://github.com/fortra/impacket) | Windows network protocols | Python | [`ce8181d`](https://github.com/fortra/impacket/tree/ce8181d0e4ed3c6f91ce5536c7490817b1c840f2) | 373 | 204,168 | 28 | 56 |
| [jwcrypto](https://github.com/latchset/jwcrypto) | Web tokens | Python | [`d66b248`](https://github.com/latchset/jwcrypto/tree/d66b248866d5860f3c11d4e2eeae98f326058e21) | 13 | 11,730 | 20 | 20 |
| [libevent](https://github.com/libevent/libevent) | Networking library | C/C++ | [`d7e23b6`](https://github.com/libevent/libevent/tree/d7e23b675629eab2fa8d3caa330c088209fee6f9) | 179 | 103,013 | 9 | 15 |
| [libssh](https://gitlab.com/libssh/libssh-mirror) | SSH library with three crypto back ends | C/C++ | [`c689fbb`](https://gitlab.com/libssh/libssh-mirror/tree/c689fbb1b9cb910bfeecaa971d43959a40c30f35) | 382 | 198,578 | 63 | 137 |
| [libssh2](https://github.com/libssh2/libssh2) | SSH library in C with OpenSSL and several other crypto back ends | C/C++ | [`42e3e67`](https://github.com/libssh2/libssh2/tree/42e3e67ecf648c2f63ee733171ae4bc743d00af2) | 138 | 61,099 | 40 | 92 |
| [libwebsockets](https://github.com/warmcat/libwebsockets) | Web sockets library | C/C++ | [`e022948`](https://github.com/warmcat/libwebsockets/tree/e0229484455376d00c12d945e4f7ee8d12f62a79) | 1,631 | 1,074,274 | 71 | 191 |
| [lighttpd](https://github.com/lighttpd/lighttpd1.4) | Web server with several TLS modules | C/C++ | [`2ddc513`](https://github.com/lighttpd/lighttpd1.4/tree/2ddc51389a139d2b08daf310596c951c1d53dc8d) | 197 | 137,880 | 12 | 57 |
| [memcached](https://github.com/memcached/memcached) | Cache server | C/C++ | [`2e0e9ff`](https://github.com/memcached/memcached/tree/2e0e9ff2547e2bbb7f9e19e2529ca84dc9280884) | 93 | 50,969 | 1 | 1 |
| [mosquitto](https://github.com/eclipse-mosquitto/mosquitto) | MQTT broker: an ordinary application that uses OpenSSL mostly through TLS | C/C++ | [`bc58528`](https://github.com/eclipse-mosquitto/mosquitto/tree/bc585281971cd97e7830655b57c2af93c8de4a03) | 1,041 | 153,425 | 8 | 18 |
| [nginx](https://github.com/nginx/nginx) | Web server | C/C++ | [`9750507`](https://github.com/nginx/nginx/tree/975050798c058715a41f3693eeaf8feb7dbfafa9) | 411 | 258,749 | 6 | 13 |
| [opensc](https://github.com/OpenSC/OpenSC) | Smart card tools | C/C++ | [`79031b0`](https://github.com/OpenSC/OpenSC/tree/79031b07f93ac4c7cf830a90471e7b078f521b55) | 390 | 261,471 | 60 | 141 |
| [openssh](https://github.com/openssh/openssh-portable) | Remote login (SSH) | C/C++ | [`322d4b6`](https://github.com/openssh/openssh-portable/tree/322d4b6ad0de0bfaa431cc5f5414245c639f8769) | 465 | 223,098 | 47 | 81 |
| [openvpn](https://github.com/OpenVPN/openvpn) | VPN in C with OpenSSL and mbedTLS back ends | C/C++ | [`730aacb`](https://github.com/OpenVPN/openvpn/tree/730aacbb59552c8e250cae96b8cb503b402f5049) | 342 | 161,429 | 18 | 44 |
| [paramiko](https://github.com/paramiko/paramiko) | SSH library: RSA, ECDSA, ECDH and DH through the cryptography package | Python | [`e930732`](https://github.com/paramiko/paramiko/tree/e93073265bd7d3347ccf9f04fc1d37708edf5ea2) | 70 | 27,641 | 38 | 41 |
| [postgres](https://github.com/postgres/postgres) | Database | C/C++ | [`33d630d`](https://github.com/postgres/postgres/tree/33d630d50b41ba2ce75422682aba3a047891307f) | 2,575 | 1,820,936 | 7 | 12 |
| [pyjwt](https://github.com/jpadilla/pyjwt) | Token signing library: loads RSA/EC keys, signs and verifies through the cryptography package | Python | [`0d231bf`](https://github.com/jpadilla/pyjwt/tree/0d231bfe088fc9af9a102ad04533daa50cbb2ac5) | 26 | 9,453 | 39 | 41 |
| [python-jose](https://github.com/mpdavis/python-jose) | Web tokens | Python | [`018b310`](https://github.com/mpdavis/python-jose/tree/018b310ddb8b50dcfd09a0c152117835a21dd656) | 38 | 6,409 | 23 | 42 |
| [redis](https://github.com/redis/redis) | In-memory database | C/C++ | [`a4bb354`](https://github.com/redis/redis/tree/a4bb3543834eb6a0625fb77f182d424a7a05c1c0) | 908 | 440,954 | 4 | 9 |
| [requests](https://github.com/psf/requests) | Web requests | Python | [`76dfda3`](https://github.com/psf/requests/tree/76dfda3dbbe33933fa68700320ad889a3b97aa6a) | 37 | 12,032 | 0 | 1 |
| [scrapy](https://github.com/scrapy/scrapy) | Web crawler | Python | [`5a327c2`](https://github.com/scrapy/scrapy/tree/5a327c210739f002b1ab422f1d1a4b332df826a3) | 557 | 113,931 | 2 | 3 |
| [synapse](https://github.com/element-hq/synapse) | Matrix chat server | Python | [`2c2045f`](https://github.com/element-hq/synapse/tree/2c2045facfb70de89bbaf98ab8d7f46bd4e6151a) | 1,039 | 486,579 | 2 | 128 |
| [tinc](https://github.com/gsliepen/tinc) | VPN | C/C++ | [`211e3df`](https://github.com/gsliepen/tinc/tree/211e3dfaef32d8736962e25f0b096dad951b7104) | 268 | 53,758 | 13 | 21 |
| [xmlsec](https://github.com/lsh123/xmlsec) | Signs and encrypts XML | C/C++ | [`91cfdcd`](https://github.com/lsh123/xmlsec/tree/91cfdcd46907133c5b2e52005c16e0d9269cf1fb) | 276 | 229,085 | 39 | 166 |
| **Together** | | | | 20,584 | 9,178,484 | 717 | 1681 |

## Files that could not be read (0)

None: every Python and C/C++ file was checked, apart from the folders that the
scanner leaves out, such as `vendor`, `third_party` and `build`.
