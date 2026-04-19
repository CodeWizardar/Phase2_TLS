import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

# --- Configuration ---
CERT_DURATION_DAYS = 365
CA_CN = "My Test CA"
SERVER_CN = "localhost" # Must match the SERVER_HOST in tls_client.py
CLIENT_CN = "TestClient"

def generate_key_and_csr(common_name: str, is_ca: bool = False):
    """Generates a private key and a Certificate Signing Request (CSR)."""
    # Generate a private key
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Create the subject name
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "NY"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, "New York"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
    ])

    # Create the CSR
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        subject
    ).sign(key, hashes.SHA256(), default_backend())

    return key, csr

def create_self_signed_cert(key: rsa.RSAPrivateKey, csr: x509.CertificateSigningRequest, issuer_key: rsa.RSAPrivateKey = None, ca_cert: x509.Certificate = None, is_ca: bool = False, is_client: bool = False):
    """Creates a self-signed or CA-signed certificate."""
    if is_ca:
        issuer_name = csr.subject
        signing_key = key
    else:
        # For server cert, issuer is the CA
        issuer_name = ca_cert.subject
        signing_key = issuer_key

    builder = x509.CertificateBuilder().subject_name(
        csr.subject
    ).issuer_name(
        issuer_name
    ).public_key(
        csr.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.datetime.now(datetime.timezone.utc)
    ).not_valid_after(
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=CERT_DURATION_DAYS)
    )

    # Add extensions
    if is_ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    else:
        # End-entity certificate extensions
        builder = builder.add_extension(
            x509.BasicConstraints(ca=False, path_length=None), critical=True
        )
        
        if not is_client:
            builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(SERVER_CN)]), critical=False
            )

        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, key_encipherment=True, data_encipherment=True, key_cert_sign=False, crl_sign=False, content_commitment=False, key_agreement=False, encipher_only=False, decipher_only=False), critical=True
        ).add_extension(
            x509.ExtendedKeyUsage([
                x509.ExtendedKeyUsageOID.CLIENT_AUTH if is_client else x509.ExtendedKeyUsageOID.SERVER_AUTH
            ]), critical=False
        )
        
    return builder.sign(signing_key, hashes.SHA256(), default_backend())

def write_key(key, filename):
    """Writes a private key to a file."""
    with open(filename, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            # It's best practice to use a password, but we use None for simple testing
            encryption_algorithm=serialization.NoEncryption(), 
        ))

def write_cert(cert, filename):
    """Writes a certificate to a file."""
    with open(filename, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))

# --- Generation Steps ---

print("Starting certificate and key generation...")

# 1. Generate CA Key and Self-Signed Certificate
print("1. Generating CA Key and Certificate...")
ca_key, ca_csr = generate_key_and_csr(CA_CN, is_ca=True)
ca_cert = create_self_signed_cert(ca_key, ca_csr, is_ca=True)
write_key(ca_key, "ca.key")
write_cert(ca_cert, "ca.crt")
print("   -> ca.key and ca.crt created.")

# 2. Generate Server Key and CA-Signed Certificate
print("2. Generating Server Key and Certificate...")
server_key, server_csr = generate_key_and_csr(SERVER_CN, is_ca=False)
server_cert = create_self_signed_cert(server_key, server_csr, issuer_key=ca_key, ca_cert=ca_cert, is_ca=False)
write_key(server_key, "server.key")
write_cert(server_cert, "server.crt")
print("   -> server.key and server.crt created.")

# 3. Generate Client Key and CA-Signed Certificate
print("3. Generating Client Key and Certificate...")
client_key, client_csr = generate_key_and_csr(CLIENT_CN, is_ca=False)
client_cert = create_self_signed_cert(client_key, client_csr, issuer_key=ca_key, ca_cert=ca_cert, is_ca=False, is_client=True)
write_key(client_key, "client.key")
write_cert(client_cert, "client.crt")
print("   -> client.key and client.crt created.")

print("\nAll necessary keys and certificates have been generated.")
print("You can now run tls_server.py and tls_client.py.")
