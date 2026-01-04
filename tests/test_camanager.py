import datetime
import os
import sys
import tempfile
import unittest
from io import StringIO
from unittest.mock import patch, MagicMock, call

from src.camanager.masterkey import MasterKeyHelper
from .data import *
from src.camanager import camanager
from src.camanager.models import DATABASE_FILENAME, CA, Certificate, Config, ConfigType, CRLSigningCertificate
from src.camanager.models import database

def create_default_config(database_ctx, password='test'):
    masterkey_helper = MasterKeyHelper()
    master_key, password_salt = masterkey_helper.generate_new_to_b64(password)

    with database_ctx:
        # Create the config
        Config.create(
            name='default_key_size',
            type=ConfigType.INT,
            value=4096
        )

        Config.create(
            name='default_hash_algo',
            type=ConfigType.STRING,
            value='sha256'
        )

        Config.create(
            name='default_validity_seconds',
            type=ConfigType.INT,
            value=390 * 24 * 60 * 60  # 390 days (Safari allows until 398 days)
        )

        Config.create(
            name='password_salt',
            type=ConfigType.BINARY,
            value=password_salt
        )

        Config.create(
            name='encrypted_masterkey',
            type=ConfigType.STRING,
            value=master_key
        )

class TestCreateVault(unittest.TestCase):
    def setUp(self) -> None:
        try:
            os.remove(DATABASE_FILENAME)
        except FileNotFoundError:
            pass

    @patch('sys.stderr', new_callable=StringIO)
    def test_create_vault_file_already_existing(self,  mock_stderr):
        with open(DATABASE_FILENAME, 'w') as f:
            f.write('')

        cam = camanager.CAManager()

        with self.assertRaises(SystemExit) as cm:
            cam.create_vault()

        self.assertEqual(f'Vault "{DATABASE_FILENAME}" is already existing\n', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

        os.remove(DATABASE_FILENAME)

class TestAddCa(unittest.TestCase):
    def setUp(self) -> None:
        try:
            os.remove(DATABASE_FILENAME)
        except FileNotFoundError:
            pass

        database.init(DATABASE_FILENAME)

        with database:
            database.create_tables([CA, Certificate, CRLSigningCertificate, Config])
            create_default_config(database)

    def tearDown(self) -> None:
        try:
            os.remove(DATABASE_FILENAME)
        except FileNotFoundError:
            pass

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_name_already_in_use(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        database.init(DATABASE_FILENAME)

        with database:
            CA.create(name='MyCAName',
                      cert=load_txt('tests/data/ca.pem'),
                      key=load_txt('tests/data/ca.key'),
                      is_intermediate=False,
                      crl_output_filename='crl.pem').save()

        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('This name is already in use. Please choose a different name', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)


    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_nopem(self,  mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write('bad line')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM certificate', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)


    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_badpem(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write('-----BEGIN CERTIFICATE-----\n*** FAKE LINE 1 ***\n*** FAKE LINE 2 ***\n'
                                '-----END CERTIFICATE-----\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM certificate', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

        os.remove(DATABASE_FILENAME)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_key_nopem(self,  mock_stderr,  mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write('bad line')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM key or password', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_key_badpem(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write('-----BEGIN RSA PRIVATE KEY-----\n*** FAKE LINE 1 ***\n*** FAKE LINE 2 ***\n'
                                '-----END RSA PRIVATE KEY-----\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM key or password', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)


    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_ca_key_not_matching(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/pkey.key'))
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('The certificate and the private key are not corresponding', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_ca_key_crl_badpem(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('y\n')
                sys.stdin.write('***BAMPEM***\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM certificate', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_ca_key_crl_badkey(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('y\n')
                sys.stdin.write(load_txt('tests/data/crl_signer.pem'))
                sys.stdin.write('***BAMKEY***\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid PEM key or password', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_ca_key_crl_key_not_matching(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('y\n')
                sys.stdin.write(load_txt('tests/data/crl_signer.pem'))
                sys.stdin.write(load_txt('tests/data/pkey.key'))
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('The certificate and the private key are not corresponding', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)


    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_ca_key_crl_not_signed_by_ca(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('y\n')
                sys.stdin.write(load_txt('tests/data/crl_signer.pem'))
                sys.stdin.write(load_txt('tests/data/crl_signer.key'))
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('The CRL certificate is not signed by the CA', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_crl_output_is_dir(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        temp_dir = tempfile.mkdtemp(suffix='.pem')
        os.makedirs(temp_dir, exist_ok=True)

        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca2.pem'))
                sys.stdin.write(load_txt('tests/data/ca2.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'{temp_dir}\n')
                sys.stdin.seek(0)
                cam.add_ca()

        self.assertEqual('The provided output path is a directory', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

        os.removedirs(temp_dir)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_crl_url_not_in_ca_empty_url(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit):
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'crl.pem\n')
                sys.stdin.write('\n')
                sys.stdin.write('\n')
                sys.stdin.write('y\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertTrue('Enter the CRL URL' in mock_stdout.getvalue())

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_crl_url_not_in_ca_bad_url(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca.pem'))
                sys.stdin.write(load_txt('tests/data/ca.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'crl.pem\n')
                sys.stdin.write('http // badurl.com\n')

                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid CRL URL', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_crl_url_in_ca(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit):
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca2.pem'))
                sys.stdin.write(load_txt('tests/data/ca2.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'crl.pem\n')
                sys.stdin.write('\n')
                sys.stdin.write('y\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertTrue('Enter the CRL URL' not in mock_stdout.getvalue())

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_bad_ocsp_url(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca2.pem'))
                sys.stdin.write(load_txt('tests/data/ca2.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'crl.pem\n')
                sys.stdin.write('bad OCSP url\n')
                sys.stdin.write('y\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('Invalid OCSP responder URL', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_script(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with self.assertRaises(SystemExit) as cm:
            with patch('sys.stdin', new_callable=StringIO):
                sys.stdin.write('MyCAName\n')
                sys.stdin.write(load_txt('tests/data/ca2.pem'))
                sys.stdin.write(load_txt('tests/data/ca2.key'))
                sys.stdin.write('n\n')
                sys.stdin.write(f'crl.pem\n')
                sys.stdin.write('http://ocsp.example.com\n')
                sys.stdin.write('not_existing_script.bat\n')
                sys.stdin.seek(0)

                cam.add_ca()

        self.assertEqual('This path is invalid', mock_stderr.getvalue())
        self.assertEqual(-1, cm.exception.code)

    @patch('src.camanager.utils.ask_password', return_value='test')
    @patch('getpass.fallback_getpass', return_value='test')
    @patch('sys.stdout', new_callable=StringIO)
    @patch('sys.stderr', new_callable=StringIO)
    def test_add_ca_script(self, mock_stderr, mock_stdout, mock_getpass, mock_askpassword):
        temp_script_fd, temp_script_path = tempfile.mkstemp()
        os.close(temp_script_fd)

        cam = camanager.CAManager()
        cam.load(dont_load_ca=True)

        with patch('sys.stdin', new_callable=StringIO):
            sys.stdin.write('MyCAName\n')
            sys.stdin.write(load_txt('tests/data/ca2.pem'))
            sys.stdin.write(load_txt('tests/data/ca2.key'))
            sys.stdin.write('y\n')
            sys.stdin.write(load_txt('tests/data/crl_signer.pem'))
            sys.stdin.write(load_txt('tests/data/crl_signer.key'))
            sys.stdin.write(f'crl.pem\n')
            sys.stdin.write('http://ocsp.example.com\n')
            sys.stdin.write(f'{temp_script_path}\n')
            sys.stdin.write(f'y\n')
            sys.stdin.seek(0)

            cam.add_ca()

        os.remove(temp_script_path)

        database.init(DATABASE_FILENAME)
        with database:
            self.assertEqual(CA.get(name='MyCAName').crl_post_script_path, temp_script_path.lower())
            self.assertEqual(CA.get(name='MyCAName').ocsp_url, 'http://ocsp.example.com')
            self.assertEqual(CA.get(name='MyCAName').crl_url, 'http://crl.example.com/crl.pem')
            self.assertEqual(CA.get(name='MyCAName').crl_output_filename, 'crl.pem')

