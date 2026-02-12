import os
from os import remove
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone


__author__ = "haho0032"
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from saml2.cert import X509CertificateManager


class TestGenerateCertificates(unittest.TestCase):
    def test_validate_with_root_cert(self):

        cert_info_ca = {
            "cn": "qwerty",
            "country_code": "qw",
            "state": "qwerty",
            "city": "qwerty",
            "organization": "qwerty",
            "organization_unit": "qwerty",
        }

        cert_info = {
            "cn": "asdfgh",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cm = X509CertificateManager()

        ca_cert, ca_key = cm.create_certificate(
            cert_info_ca,
            request=False,
            write_to_file=True,
            cert_dir=f"{os.path.dirname(os.path.abspath(__file__))}/pki",
        )

        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)

        ca_cert_str = cm.read_str_from_file(ca_cert)
        ca_key_str = cm.read_str_from_file(ca_key)

        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str)

        valid, mess = cm.verify(ca_cert_str, cert_str)
        self.assertTrue(valid)

        false_ca_cert, false_ca_key = cm.create_certificate(cert_info_ca, request=False, write_to_file=False)
        false_req_cert_str_1, false_req_key_str_1 = cm.create_certificate(cert_info_ca, request=True)
        false_cert_str_1 = cm.create_cert_signed_certificate(false_ca_cert, false_ca_key, false_req_cert_str_1)
        false_req_cert_str_2, false_req_key_str_2 = cm.create_certificate(cert_info, request=True)
        false_cert_str_2 = cm.create_cert_signed_certificate(false_ca_cert, false_ca_key, false_req_cert_str_2)

        valid, mess = cm.verify(false_ca_cert, cert_str)
        self.assertFalse(valid)
        valid, mess = cm.verify(false_ca_cert, false_cert_str_1)
        self.assertFalse(valid)
        valid, mess = cm.verify(ca_cert_str, false_cert_str_2)
        self.assertFalse(valid)

        if "z" in cert_str:
            false_cert_str = cert_str.replace("z", "x")
            valid, mess = cm.verify(ca_cert_str, false_cert_str)
            self.assertFalse(valid)

        remove(ca_cert)
        remove(ca_key)

    def test_validate_cert_chains(self):

        cert_info_ca = {
            "cn": "qwerty",
            "country_code": "qw",
            "state": "qwerty",
            "city": "qwerty",
            "organization": "qwerty",
            "organization_unit": "qwerty",
        }

        cert_intermediate_1_info = {
            "cn": "intermediate_1",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cert_intermediate_2_info = {
            "cn": "intermediate_2",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cert_client_cert_info = {
            "cn": "intermediate_1",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cm = X509CertificateManager()

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False)

        req_cert_str, intermediate_1_key_str = cm.create_certificate(cert_intermediate_1_info, request=True)
        intermediate_cert_1_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str)

        req_cert_str, intermediate_2_key_str = cm.create_certificate(cert_intermediate_2_info, request=True)
        intermediate_cert_2_str = cm.create_cert_signed_certificate(
            intermediate_cert_1_str, intermediate_1_key_str, req_cert_str
        )

        req_cert_str, client_key_str = cm.create_certificate(cert_client_cert_info, request=True)
        client_cert_str = cm.create_cert_signed_certificate(
            intermediate_cert_2_str, intermediate_2_key_str, req_cert_str
        )

        cert_chain = [intermediate_cert_2_str, intermediate_cert_1_str, ca_cert_str]

        valid, mess = cm.verify_chain(cert_chain, client_cert_str)
        self.assertTrue(valid)

    def test_validate_passphrase(self):

        cert_info_ca = {
            "cn": "qwerty",
            "country_code": "qw",
            "state": "qwerty",
            "city": "qwerty",
            "organization": "qwerty",
            "organization_unit": "qwerty",
        }

        cert_info = {
            "cn": "intermediate_1",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cm = X509CertificateManager()

        ca_cert_str, ca_key_str = cm.create_certificate(
            cert_info_ca, request=False, passphrase=b"qwerty"
        )

        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str, passphrase=b"qwerty")

        valid = False
        try:
            cert_str = cm.create_cert_signed_certificate(
                ca_cert_str, ca_key_str, req_cert_str, passphrase="qwertyqwerty"
            )
        except Exception:
            valid = True

        self.assertTrue(valid)

    def test_validate_expire(self):

        cert_info_ca = {
            "cn": "qwerty",
            "country_code": "qw",
            "state": "qwerty",
            "city": "qwerty",
            "organization": "qwerty",
            "organization_unit": "qwerty",
        }

        cert_info = {
            "cn": "intermediate_1",
            "country_code": "as",
            "state": "asdfgh",
            "city": "asdfgh",
            "organization": "asdfgh",
            "organization_unit": "asdfg",
        }

        cm = X509CertificateManager()

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False)

        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str)

        valid, mess = cm.verify(ca_cert_str, cert_str)

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False, valid_from=1000, valid_to=100000)
        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str)
        valid, mess = cm.verify(ca_cert_str, cert_str)
        self.assertFalse(valid)

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False)
        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(
            ca_cert_str, ca_key_str, req_cert_str, valid_from=1000, valid_to=100000
        )
        valid, mess = cm.verify(ca_cert_str, cert_str)
        self.assertFalse(valid)

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False, valid_from=0, valid_to=1)
        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str)
        time.sleep(2)
        valid, mess = cm.verify(ca_cert_str, cert_str)
        self.assertFalse(valid)

        ca_cert_str, ca_key_str = cm.create_certificate(cert_info_ca, request=False)
        req_cert_str, req_key_str = cm.create_certificate(cert_info, request=True)
        cert_str = cm.create_cert_signed_certificate(ca_cert_str, ca_key_str, req_cert_str, valid_from=0, valid_to=1)
        time.sleep(2)
        valid, mess = cm.verify(ca_cert_str, cert_str)
        self.assertFalse(valid)

    def test_validate_with_ec_cert(self):
        cm = X509CertificateManager()
        now = datetime.now(timezone.utc)

        # Generate EC CA key and self-signed certificate
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
            x509.NameAttribute(NameOID.COMMON_NAME, "EC Test CA"),
        ])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_subject)
            .issuer_name(ca_subject)
            .public_key(ca_key.public_key())
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .sign(ca_key, hashes.SHA256())
        )
        ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

        # Generate EC leaf key and CA-signed certificate
        leaf_key = ec.generate_private_key(ec.SECP256R1())
        leaf_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
            x509.NameAttribute(NameOID.COMMON_NAME, "EC Test Leaf"),
        ])
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(leaf_subject)
            .issuer_name(ca_subject)
            .public_key(leaf_key.public_key())
            .serial_number(2)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .sign(ca_key, hashes.SHA256())
        )
        leaf_cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)

        valid, mess = cm.verify(ca_cert_pem, leaf_cert_pem)
        self.assertTrue(valid)

        # Verify that a leaf cert signed by a different EC CA fails
        other_key = ec.generate_private_key(ec.SECP256R1())
        other_subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Other EC CA"),
        ])
        other_ca_cert = (
            x509.CertificateBuilder()
            .subject_name(other_subject)
            .issuer_name(other_subject)
            .public_key(other_key.public_key())
            .serial_number(3)
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .sign(other_key, hashes.SHA256())
        )
        other_ca_pem = other_ca_cert.public_bytes(serialization.Encoding.PEM)

        valid, mess = cm.verify(other_ca_pem, leaf_cert_pem)
        self.assertFalse(valid)
