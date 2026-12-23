import io
import os
import tempfile
import unittest
import zipfile
from unittest.mock import patch

from keylime import tenant
from keylime.tenant import Tenant, UserError, _parse_action_list, _validate_action_list


def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def validate(files):
    with zipfile.ZipFile(io.BytesIO(make_zip(files))) as zf:
        _validate_action_list(zf)


class TestParseActionList(unittest.TestCase):
    """Cases from rust-keylime keylime/src/list_parser.rs"""

    def test_agent_grammar(self):
        cases = {
            "": [],
            "[]": [],
            " \n \t \r": [],
            "'', ''": [],
            "default": ["default"],
            "aa,bb,cc": ["aa", "bb", "cc"],
            "aa bb cc": ["aa", "bb", "cc"],
            "aa\nbb\ncc": ["aa", "bb", "cc"],
            "aa\tbb\rcc": ["aa", "bb", "cc"],
            "[aa, bb]": ["aa", "bb"],
            "['aa', \"bb\"]": ["'aa'", '"bb"'],
            "aa 'bb' \"cc\"": ["aa", "'bb'", '"cc"'],
            "'[default]'": ["'[default]'"],
            '["]': ['"'],
            "]": ["]"],
            "[a,": ["[a"],
            "[a b": ["[a", "b"],
            "'[  ]": ["'[", "]"],
            "a,\n": ["a"],
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(_parse_action_list(text), expected)

    def test_agent_parse_errors(self):
        for text in (",,", "a,,b", "[a] b"):
            with self.subTest(text=text):
                with self.assertRaises(ValueError):
                    _parse_action_list(text)


class TestValidateActionList(unittest.TestCase):
    def test_no_action_list(self):
        validate({"foo.txt": "x"})

    def test_exact_file_name(self):
        validate({"action_list": "local_action_rm_ssh.sh", "local_action_rm_ssh.sh": "#!/bin/sh\n"})

    def test_legacy_python_name(self):
        validate({"action_list": "local_action_a", "local_action_a.py": ""})

    def test_agent_separators(self):
        files = {"a": "", "b": ""}
        for text in ("a\nb", "a b", "[a, b]", "a,b\n"):
            with self.subTest(text=text):
                validate({"action_list": text, **files})

    def test_missing_reports_raw_entry_once(self):
        with self.assertRaises(UserError) as ctx:
            validate({"action_list": "a,b,b", "a": ""})
        msg = str(ctx.exception)
        self.assertIn("not in the payload: b.", msg)
        self.assertNotIn("b.py", msg)
        self.assertIn("--include", msg)

    def test_unparsable(self):
        for text in (",,", "a,,b"):
            with self.subTest(text=text):
                with self.assertRaises(UserError):
                    validate({"action_list": text, "a": "", "b": ""})

    def test_empty_list_warns(self):
        with self.assertLogs(tenant.logger, "WARNING"):
            validate({"action_list": ",\n"})

    def test_not_utf8(self):
        with self.assertRaises(UserError) as ctx:
            validate({"action_list": b"\xff\xfe"})
        self.assertIn("UTF-8", str(ctx.exception))

    def test_path_entry(self):
        with self.assertRaises(UserError) as ctx:
            validate({"action_list": "../escape", "escape": ""})
        self.assertIn("../escape", str(ctx.exception))


class TestInitAddChecksActionList(unittest.TestCase):
    def test_init_add_rejects_missing_action(self):
        with tempfile.TemporaryDirectory() as ca_dir, tempfile.TemporaryDirectory() as incl_dir:
            for name in ("cacert.crt", "agent-private.pem", "RevocationNotifier-private.pem"):
                with open(os.path.join(ca_dir, name), "w", encoding="utf-8"):
                    pass
            with open(os.path.join(incl_dir, "action_list"), "w", encoding="utf-8") as f:
                f.write("local_action_missing")

            packages = {
                "agent": (make_zip({"agent-cert.crt": "cert"}), 1, "agent"),
                "RevocationNotifier": (
                    make_zip({"RevocationNotifier-private.pem": "key", "RevocationNotifier-cert.crt": "cert"}),
                    2,
                    "RevocationNotifier",
                ),
            }
            t = Tenant.__new__(Tenant)
            t.agent_uuid = "agent"
            t.registrar_ip = "127.0.0.1"
            t.registrar_port = "8890"
            t.tls_context = None
            t.verifier_id = None
            args = {
                "agent_ip": "127.0.0.1",
                "agent_port": 9002,
                "verify": False,
                "ca_dir": ca_dir,
                "incl_dir": incl_dir,
            }

            with (
                patch.object(tenant.registrar_client, "getData", return_value={"ip": None, "port": None}),
                patch.object(Tenant, "ensure_registrar_version", return_value="2.0"),
                patch.object(tenant.config, "getlist", return_value=[]),
                patch.object(tenant.policies, "process_policy", return_value=(None,) * 7),
                patch.object(tenant.ca_util, "ask_password"),
                patch.object(tenant.ca_util, "cmd_certpkg", side_effect=lambda _, name: packages[name]),
            ):
                with self.assertRaises(UserError) as ctx:
                    t.init_add(args)
            self.assertIn("local_action_missing", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
