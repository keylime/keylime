"""Unit tests for the signature database checks in keylime.mba.elchecking."""

import hashlib
import unittest

import keylime.mba.elchecking.example  # noqa: F401  # pylint: disable=unused-import
from keylime.mba.elchecking import policies, tests

# EFI signature types as printed by tpm2-tools >= 5.2 and, with _OLD, by older versions
SHA256 = "c1c41626-504c-4092-aca9-41f936934328"
X509 = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"
SHA256_OLD = "2616c4c1-4c50-9240-aca9-41f936934328"
X509_OLD = "a159c0a5-e494-a74a-87b5-ab155c2bf072"
# EFI_CERT_X509_SHA256_GUID, a type the dbx check does not look at
X509_SHA256 = "3bd2a492-96c0-4079-b420-fcf98ef103ed"
TYPES = [X509_OLD, SHA256_OLD, X509, SHA256]
# EFI_IMAGE_SECURITY_DATABASE_GUID, the VariableName of dbx, in the same two spellings
DATABASE = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
DATABASE_OLD = "cbb219d7-3a3d-9645-a3bc-dad00e67656f"

OWNER_A = "11111111-1111-1111-1111-111111111111"
OWNER_B = "22222222-2222-2222-2222-222222222222"


def sig(owner, data):
    return {"SignatureOwner": owner, "SignatureData": data}


def sig_list(sig_type, *keys):
    return {"SignatureType": sig_type, "Keys": list(keys)}


A = sig(OWNER_A, "a1" * 32)
B = sig(OWNER_B, "b1" * 32)
CERT = sig(OWNER_A, "3082" + "c0" * 40)


class TestKeySupersetMulti(unittest.TestCase):
    def test_accepts(self):
        cases = [
            ("one list", [A, B], [sig_list(SHA256, A, B)]),
            ("more keys than required", [A], [sig_list(SHA256, A, B)]),
            ("two lists of the same type", [A, B], [sig_list(SHA256, A), sig_list(SHA256, B)]),
            ("SHA256 and X509 lists", [A, CERT], [sig_list(SHA256, A), sig_list(X509, CERT)]),
            ("old GUID spelling", [A, CERT], [sig_list(SHA256_OLD, A), sig_list(X509_OLD, CERT)]),
            ("list of another type is skipped", [A], [sig_list(SHA256, A), sig_list(X509_SHA256, B)]),
            ("nothing required", [], []),
        ]
        for name, required, subject in cases:
            with self.subTest(name):
                self.assertEqual(tests.KeySupersetMulti(TYPES, required).why_not({}, subject), "")

    def test_rejects(self):
        cases = [
            ("key missing", [A, B], [sig_list(SHA256, A), sig_list(SHA256, CERT)], B["SignatureData"]),
            # keys is an Iterable and must not be consumed before the check
            ("required keys from an iterator", iter([A, B]), [sig_list(SHA256, A)], B["SignatureData"]),
            ("key only in a skipped list", [A, B], [sig_list(SHA256, A), sig_list(X509_SHA256, B)], "Keys lacks"),
            ("same data, other owner", [B], [sig_list(SHA256, sig(OWNER_A, B["SignatureData"]))], "Keys lacks"),
            ("no list of a checked type", [A], [sig_list(X509_SHA256, A)], "has no signature list"),
            ("not a list", [A], sig_list(SHA256, A), "is not a list"),
            ("element is not a dict", [A], [sig_list(SHA256, A), "x"], "[1] is not a dict"),
            ("list without SignatureType", [A], [{"Keys": [A]}], "has no 'SignatureType' field"),
            ("SignatureType is not a str", [A], [{"SignatureType": None, "Keys": [A]}], "SignatureType is not a str"),
            ("malformed list, nothing required", [], [{"SignatureType": None}], "SignatureType is not a str"),
            ("list without Keys", [A], [{"SignatureType": SHA256}], "has no 'Keys' field"),
            ("Keys is not a list", [A], [{"SignatureType": SHA256, "Keys": "x"}], "Keys is not a list"),
            ("key without SignatureData", [A], [sig_list(SHA256, A, {"SignatureOwner": OWNER_B})], "field names"),
        ]
        for name, required, subject, expected in cases:
            with self.subTest(name):
                self.assertIn(expected, tests.KeySupersetMulti(TYPES, required).why_not({}, subject))


def digest(measured):
    return hashlib.sha256(measured.encode()).hexdigest()


def event(pcr, event_type, measured, **fields):
    return {
        "PCRIndex": pcr,
        "EventType": event_type,
        "Digests": [{"AlgorithmId": "sha256", "Digest": digest(measured)}],
        **fields,
    }


# A minimal reference state and event log for the "example" policy, made-up content only; evaluate() adds dbx
REFSTATE = {
    "scrtm_and_bios": [
        {"scrtm": {"sha256": "0x" + digest("scrtm")}, "platform_firmware": [{"sha256": "0x" + digest("firmware")}]}
    ],
    "pk": [],
    "kek": [],
    "db": [],
    "mokdig": [],
    "mokxdig": [],
    "kernels": [
        {
            "shim_authcode_sha256": "0x" + digest("shim"),
            "grub_authcode_sha256": "0x" + digest("grub"),
            "kernel_authcode_sha256": "0x" + digest("kernel"),
            "initrd_plain_sha256": "0x" + digest("initrd"),
            "kernel_cmdline": "root=.*",
        }
    ],
}

EVENTS = [
    event(0, "EV_S_CRTM_VERSION", "scrtm"),
    event(0, "EV_EFI_PLATFORM_FIRMWARE_BLOB", "firmware"),
    event(4, "EV_EFI_BOOT_SERVICES_APPLICATION", "shim"),
    event(4, "EV_EFI_BOOT_SERVICES_APPLICATION", "grub"),
    event(4, "EV_EFI_BOOT_SERVICES_APPLICATION", "kernel"),
    event(9, "EV_IPL", "initrd", Event={"String": "/boot/initrd"}),
    event(9, "EV_IPL", "vmlinuz", Event={"String": "/boot/vmlinuz"}),
    event(8, "EV_IPL", "root=/dev/vda1", Event={"String": "kernel_cmdline: root=/dev/vda1"}),
]


def evaluate(required, dbx_lists, variable_name=DATABASE):
    dbx_keys = [{**key, "SignatureData": "0x" + key["SignatureData"]} for key in required]
    variable = {"VariableName": variable_name, "UnicodeName": "dbx", "VariableData": dbx_lists}
    dbx = event(7, "EV_EFI_VARIABLE_DRIVER_CONFIG", "dbx", Event=variable)
    return policies.evaluate("example", {**REFSTATE, "dbx": dbx_keys}, {"events": EVENTS + [dbx]})


class TestExamplePolicyDbx(unittest.TestCase):
    def test_dbx_accepted(self):
        cases = [
            ("one list", [A, B], [sig_list(SHA256, A, B)], DATABASE),
            ("two lists", [A, B], [sig_list(SHA256, A), sig_list(SHA256, B)], DATABASE),
            ("SHA256 and X509 lists", [A, CERT], [sig_list(SHA256, A), sig_list(X509, CERT)], DATABASE),
            ("old GUID spelling", [A, CERT], [sig_list(SHA256_OLD, A), sig_list(X509_OLD, CERT)], DATABASE_OLD),
            ("nothing required", [], [sig_list(SHA256, A), sig_list(X509, CERT)], DATABASE),
        ]
        for name, required, dbx_lists, variable_name in cases:
            with self.subTest(name):
                self.assertEqual(evaluate(required, dbx_lists, variable_name), "")

    def test_dbx_key_missing(self):
        self.assertIn("Keys lacks", evaluate([A, B], [sig_list(SHA256, A), sig_list(SHA256, CERT)]))


if __name__ == "__main__":
    unittest.main()
