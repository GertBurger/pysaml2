#!/usr/bin/env python
from saml2.cert import X509CertificateManager


__author__ = "haho0032"


cert_info_ca = {
    "cn": "localhost.ca",
    "country_code": "se",
    "state": "ac",
    "city": "umea",
    "organization": "ITS Umea University",
    "organization_unit": "DIRG",
}

cm = X509CertificateManager()

ca_cert, ca_key = cm.create_certificate(cert_info_ca, request=False, write_to_file=True, cert_dir="./")
