"""Convert the inspected public DigiCert root to a BearSSL trust anchor."""
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
root=Path(__file__).resolve().parent.parent
c=x509.load_der_x509_certificate((root/"analysis/DigiCertGlobalRootG3.crt").read_bytes())
def array(name,data):
    rows=["    "+", ".join("0x%02x"%v for v in data[i:i+16])+"," for i in range(0,len(data),16)]
    return "static const unsigned char "+name+"[] = {\n"+"\n".join(rows)+"\n};\n"
s="/* DigiCert Global Root G3; public certificate, not a private key. */\n"
s+=array("root_dn",c.subject.public_bytes())
s+=array("root_q",c.public_key().public_bytes(Encoding.X962,PublicFormat.UncompressedPoint))
s+="""static const br_x509_trust_anchor builtin_root = {
    { (unsigned char *)root_dn, sizeof root_dn }, BR_X509_TA_CA,
    { BR_KEYTYPE_EC, { .ec = { BR_EC_secp384r1, (unsigned char *)root_q, sizeof root_q } } }
};
"""
(root/"src/trust.h").write_text(s)
