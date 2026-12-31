import unittest

from keylime.mba.elchecking import tests

SHA256 = "c1c41626-504c-4092-aca9-41f936934328"
SHA256_OLD_ORDER = "2616c4c1-4c50-9240-aca9-41f936934328"
X509 = "a5c059a1-94e4-4aa7-87b5-ab155c2bf072"

KEY_A = {"SignatureOwner": "11111111-1111-1111-1111-111111111111", "SignatureData": "aa" * 32}
KEY_B = {"SignatureOwner": "22222222-2222-2222-2222-222222222222", "SignatureData": "bb" * 32}
KEY_C = {"SignatureOwner": "33333333-3333-3333-3333-333333333333", "SignatureData": "cc" * 32}


class TestKeySupersetMulti(unittest.TestCase):
    def test_single_list(self) -> None:
        test = tests.KeySupersetMulti([SHA256], [KEY_A, KEY_B])
        self.assertEqual("", test.why_not({}, [{"SignatureType": SHA256, "Keys": [KEY_A, KEY_B]}]))

    def test_required_keys_spread_over_several_lists(self) -> None:
        # The case that KeySuperset rejects with "is longer (2) than the applicable tests (1)"
        subject = [{"SignatureType": SHA256, "Keys": [KEY_A]}, {"SignatureType": SHA256, "Keys": [KEY_B]}]
        self.assertNotEqual("", tests.KeySuperset(SHA256, [KEY_A, KEY_B]).why_not({}, subject))
        self.assertEqual("", tests.KeySupersetMulti([SHA256], [KEY_A, KEY_B]).why_not({}, subject))

    def test_extra_keys_are_allowed(self) -> None:
        subject = [{"SignatureType": SHA256, "Keys": [KEY_A, KEY_C]}, {"SignatureType": SHA256, "Keys": [KEY_B]}]
        self.assertEqual("", tests.KeySupersetMulti([SHA256], [KEY_A, KEY_B]).why_not({}, subject))

    def test_missing_key_is_still_rejected(self) -> None:
        subject = [{"SignatureType": SHA256, "Keys": [KEY_A]}, {"SignatureType": SHA256, "Keys": [KEY_C]}]
        self.assertIn("lacks", tests.KeySupersetMulti([SHA256], [KEY_A, KEY_B]).why_not({}, subject))

    def test_several_signature_types(self) -> None:
        subject = [{"SignatureType": SHA256, "Keys": [KEY_A]}, {"SignatureType": X509, "Keys": [KEY_B]}]
        self.assertEqual("", tests.KeySupersetMulti([X509, SHA256], [KEY_A, KEY_B]).why_not({}, subject))

    def test_key_in_a_list_of_another_type_does_not_count(self) -> None:
        subject = [{"SignatureType": SHA256, "Keys": [KEY_A]}, {"SignatureType": X509, "Keys": [KEY_B]}]
        self.assertIn("lacks", tests.KeySupersetMulti([SHA256], [KEY_A, KEY_B]).why_not({}, subject))

    def test_other_byte_order_does_not_match(self) -> None:
        subject = [{"SignatureType": SHA256_OLD_ORDER, "Keys": [KEY_A]}]
        self.assertIn("lacks", tests.KeySupersetMulti([SHA256], [KEY_A]).why_not({}, subject))
        self.assertEqual("", tests.KeySupersetMulti([SHA256_OLD_ORDER], [KEY_A]).why_not({}, subject))

    def test_no_lists(self) -> None:
        self.assertIn("lacks", tests.KeySupersetMulti([SHA256], [KEY_A]).why_not({}, []))

    def test_malformed_subject(self) -> None:
        test = tests.KeySupersetMulti([SHA256], [KEY_A])
        self.assertEqual("is not a list", test.why_not({}, {"SignatureType": SHA256}))
        self.assertIn("is not a dict", test.why_not({}, ["abc"]))
        self.assertIn("is not a list", test.why_not({}, [{"SignatureType": SHA256, "Keys": "abc"}]))

    def test_unhashable_or_missing_signature_type_is_rejected(self) -> None:
        test = tests.KeySupersetMulti([SHA256], [KEY_A])
        for bad in ([], {}, None, 5):
            with self.subTest(signature_type=bad):
                self.assertIn("is not a str", test.why_not({}, [{"SignatureType": bad, "Keys": []}]))
        self.assertIn("is not a str", test.why_not({}, [{"Keys": []}]))


if __name__ == "__main__":
    unittest.main()
