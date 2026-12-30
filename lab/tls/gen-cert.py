import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([
    x509.NameAttribute(NameOID.COMMON_NAME, "lab.vibora.local"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Laboratorio Vibora"),
])

not_before = datetime.datetime(2000, 1, 1, tzinfo=datetime.timezone.utc)
not_after = datetime.datetime(2000, 1, 2, tzinfo=datetime.timezone.utc)

cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(not_before)
    .not_valid_after(not_after)
    .sign(key, hashes.SHA256())
)

with open("lab.key", "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))

with open("lab.crt", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

print("gerado: validade", not_before, "a", not_after)
