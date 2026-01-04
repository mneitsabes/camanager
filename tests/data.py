from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes


def load_cert(filename: str) -> x509.Certificate:
    with open(filename, 'rb') as f:
        return x509.load_pem_x509_certificate(f.read(), default_backend())


def load_csr(filename: str) -> x509.CertificateSigningRequest:
    with open(filename, 'rb') as f:
        return x509.load_pem_x509_csr(f.read(), default_backend())


def load_pkey(filename: str) -> PrivateKeyTypes:
    with open(filename, 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())


def load_txt(filename: str) -> str:
    with open(filename, 'r') as f:
        return f.read()


def get_ca_obj() -> x509.Certificate:
    return load_cert('tests/data/ca.pem')


def get_cert_obj() ->  x509.Certificate:
    return load_cert('tests/data/cert.pem')


def get_cert_text() -> str:
    return load_txt('tests/data/cert.txt')


def get_csr_obj() -> x509.CertificateSigningRequest:
    return load_csr('tests/data/csr.pem')


def get_csr_text() -> str:
    return load_txt('tests/data/csr.txt')


def get_privatekey_obj() -> PrivateKeyTypes:
    return load_pkey('tests/data/pkey.key')

def get_selfsign_cert_obj() ->  x509.Certificate:
    return load_cert('tests/data/self-sign.pem')

def get_cert_with_crl_ocsp_obj() ->  x509.Certificate:
    return load_cert('tests/data/cert-with-crl-ocsp.pem')
