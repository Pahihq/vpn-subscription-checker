# Russian Trusted CA for bank probes

Official download URLs (retrieved over verified HTTPS on 2026-12-18):

- https://gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt
- https://gu-st.ru/content/lending/russian_trusted_sub_ca_pem.crt

Source instructions: https://developers.sber.ru/help/certificates/how-to and
https://www.gosuslugi.ru/crt. The files are normalized to PEM. Their SHA-256
certificate fingerprints (DER, not the PEM file checksum) are pinned in
`tests/test_bank_policy.py`:

- Root: `D2:6D:2D:02:31:B7:C3:9F:92:CC:73:85:12:BA:54:10:35:19:E4:40:5D:68:B5:BD:70:3E:97:88:CA:8E:CF:31`
- Sub: `BB:BD:E2:10:3E:79:0B:99:9E:C6:2B:D0:3C:F6:25:A5:A2:E7:C3:16:E1:0A:FE:6A:49:0E:ED:EA:D8:B3:FD:9B`

The image verifies the intermediate against the root and builds a separate
`/usr/local/share/vpn-checker/bank-ca.pem` from system roots and these certificates.
Only service requests whose exact hostname is present in `config/banks.json`
receive this file via `curl --cacert`. The global trust store is unchanged.
Hostname, validity and certificate chain verification remain enabled.

For source runs outside Docker, create this bundle at the same path before
running bank probes. A missing bundle fails closed; it never enables insecure TLS.
When updating certificates, fetch from the official source, verify the chain,
review the fingerprints and update the pin test explicitly.
