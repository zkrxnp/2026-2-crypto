"""Build a pin list from public certificates verified through a trusted channel."""

import argparse
import base64
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from server import MAX_CERTIFICATE_LEN, NICK_RE, ProtocolError, validate_certificate


def trust_record(nickname: str, pem: str) -> dict:
    if not NICK_RE.fullmatch(nickname):
        raise ValueError("닉네임 형식이 올바르지 않습니다.")
    certificate = x509.load_pem_x509_certificate(validate_certificate(pem, nickname).encode("ascii"))
    key = certificate.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("P-256 공개 인증서가 필요합니다.")
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        pass
    else:
        if not usage.digital_signature:
            raise ValueError("전자서명 용도의 공개 인증서가 필요합니다.")
    return {
        "id": nickname,
        "fingerprint": certificate.fingerprint(hashes.SHA256()).hex(),
        "signingKey": base64.b64encode(key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo,
        )).decode("ascii"),
        "notBefore": int(certificate.not_valid_before_utc.timestamp() * 1000),
        "notAfter": int(certificate.not_valid_after_utc.timestamp() * 1000),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("certificate", metavar="NICK=PUBLIC.pem", nargs="+")
    args = parser.parse_args()
    records = {}
    try:
        for item in args.certificate:
            nickname, name = item.split("=", 1)
            if nickname in records:
                raise ValueError("신뢰 목록에 같은 닉네임을 두 번 등록할 수 없습니다.")
            filename = Path(name)
            if filename.stat().st_size > MAX_CERTIFICATE_LEN:
                raise ValueError("공개 인증서가 너무 큽니다.")
            records[nickname] = trust_record(nickname, filename.read_text(encoding="ascii"))
        if len(records) > 100:
            raise ValueError("신뢰 목록은 최대 100개 ID까지 지원합니다.")
        with args.output.open("x", encoding="utf-8") as output:
            json.dump({"version": 1, "certificates": list(records.values())}, output, ensure_ascii=False, indent=2)
    except (OSError, ValueError, ProtocolError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
