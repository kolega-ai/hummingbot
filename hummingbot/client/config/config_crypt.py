import binascii
import json
from abc import ABC, abstractmethod

from eth_account import Account
from eth_keyfile.keyfile import (
    DKLEN,
    SCRYPT_P,
    SCRYPT_R,
    Random,
    _pbkdf2_hash,
    _scrypt_hash,
    big_endian_to_int,
    encode_hex_no_prefix,
    encrypt_aes_ctr,
    get_default_work_factor_for_kdf,
    keccak,
)
from pydantic import SecretStr

from hummingbot.client.settings import CONF_DIR_PATH

PASSWORD_VERIFICATION_WORD = "HummingBot"
PASSWORD_VERIFICATION_PATH = CONF_DIR_PATH / ".password_verification"

# Security configuration constants (2024 standards)
SECURITY_CONFIG = {
    # Scrypt parameters (preferred for new encryptions)
    'SCRYPT_WORK_FACTOR': 1048576,  # 2^20, increased from 262144 for enhanced security
    'SCRYPT_R': 8,
    'SCRYPT_P': 1,
    
    # PBKDF2 parameters (fallback)
    'PBKDF2_ITERATIONS': 600000,  # OWASP 2024 recommendation, increased from ~262144
    
    # General security parameters
    'SALT_SIZE': 32,  # Increased from 16 bytes for enhanced security
    'SECURITY_VERSION': 2,  # Track security improvements
    
    # Legacy thresholds for migration detection
    'LEGACY_SCRYPT_THRESHOLD': 524288,  # Consider anything below this as legacy
    'LEGACY_PBKDF2_THRESHOLD': 400000,  # Consider anything below this as legacy
    'LEGACY_SALT_SIZE': 16,
}


class BaseSecretsManager(ABC):
    def __init__(self, password: str):
        self._password = password

    @property
    def password(self) -> SecretStr:
        return SecretStr(self._password)

    @abstractmethod
    def encrypt_secret_value(self, attr: str, value: str):
        pass

    @abstractmethod
    def decrypt_secret_value(self, attr: str, value: str) -> str:
        pass


class ETHKeyFileSecretManger(BaseSecretsManager):
    def __init__(self, password: str, preferred_kdf: str = "scrypt"):
        """
        Initialize with enhanced security options.
        
        Args:
            password: The password for encryption/decryption
            preferred_kdf: Preferred key derivation function ("scrypt" or "pbkdf2")
                          Scrypt is preferred for better GPU attack resistance
        """
        super().__init__(password)
        self._preferred_kdf = preferred_kdf
        
    def encrypt_secret_value(self, attr: str, value: str):
        if self._password is None:
            raise ValueError(f"Could not encrypt secret attribute {attr} because no password was provided.")
        password_bytes = self._password.encode()
        value_bytes = value.encode()
        # Use enhanced security parameters with preferred KDF
        keyfile_json = _create_v3_keyfile_json(value_bytes, password_bytes, kdf=self._preferred_kdf)
        json_str = json.dumps(keyfile_json)
        encrypted_value = binascii.hexlify(json_str.encode()).decode()
        return encrypted_value

    def decrypt_secret_value(self, attr: str, value: str) -> str:
        if self._password is None:
            raise ValueError(f"Could not decrypt secret attribute {attr} because no password was provided.")
        value = binascii.unhexlify(value)
        decrypted_value = Account.decrypt(value.decode(), self._password).decode()
        return decrypted_value
    
    def is_legacy_encrypted_value(self, encrypted_value: str) -> bool:
        """
        Check if an encrypted value uses legacy (weak) cryptographic parameters.
        
        Args:
            encrypted_value: The encrypted value to check
            
        Returns:
            True if the value uses legacy parameters
        """
        return is_legacy_encryption(encrypted_value)
    
    def get_encryption_info(self, encrypted_value: str) -> dict:
        """
        Get detailed information about the encryption strength of a value.
        
        Args:
            encrypted_value: The encrypted value to analyze
            
        Returns:
            Dictionary with encryption information
        """
        return get_encryption_strength_info(encrypted_value)
    
    def migrate_encrypted_value(self, attr: str, legacy_encrypted_value: str) -> str:
        """
        Migrate a legacy encrypted value to use stronger cryptographic parameters.
        
        Args:
            attr: The attribute name being migrated
            legacy_encrypted_value: The legacy encrypted value
            
        Returns:
            New encrypted value with enhanced security parameters
            
        Raises:
            ValueError: If decryption fails or password is not provided
        """
        if self._password is None:
            raise ValueError(f"Could not migrate secret attribute {attr} because no password was provided.")
        
        # Decrypt the legacy value
        decrypted_value = self.decrypt_secret_value(attr, legacy_encrypted_value)
        
        # Re-encrypt with enhanced security parameters
        return self.encrypt_secret_value(attr, decrypted_value)


def store_password_verification(secrets_manager: BaseSecretsManager):
    encrypted_word = secrets_manager.encrypt_secret_value(PASSWORD_VERIFICATION_WORD, PASSWORD_VERIFICATION_WORD)
    with open(PASSWORD_VERIFICATION_PATH, "w") as f:
        f.write(encrypted_word)


def validate_password(secrets_manager: BaseSecretsManager) -> bool:
    valid = False
    with open(PASSWORD_VERIFICATION_PATH, "r") as f:
        encrypted_word = f.read()
    try:
        decrypted_word = secrets_manager.decrypt_secret_value(PASSWORD_VERIFICATION_WORD, encrypted_word)
        valid = decrypted_word == PASSWORD_VERIFICATION_WORD
    except ValueError as e:
        if str(e) != "MAC mismatch":
            raise e
    return valid


def is_legacy_encryption(encrypted_data_hex: str) -> bool:
    """
    Check if encrypted data uses legacy (weak) cryptographic parameters.
    
    Args:
        encrypted_data_hex: Hexadecimal encoded encrypted keyfile data
        
    Returns:
        True if the data uses legacy parameters that should be migrated
    """
    try:
        # Decode hex and parse JSON
        json_data = json.loads(binascii.unhexlify(encrypted_data_hex).decode())
        
        # Check security version first
        security_version = json_data.get('security_version', 1)
        if security_version >= SECURITY_CONFIG['SECURITY_VERSION']:
            return False
            
        # Check crypto parameters
        crypto = json_data.get('crypto', {})
        kdf = crypto.get('kdf')
        kdfparams = crypto.get('kdfparams', {})
        
        if kdf == 'scrypt':
            # Check scrypt N parameter
            n_value = kdfparams.get('n', 0)
            return n_value < SECURITY_CONFIG['LEGACY_SCRYPT_THRESHOLD']
        elif kdf == 'pbkdf2':
            # Check PBKDF2 iteration count
            c_value = kdfparams.get('c', 0)
            return c_value < SECURITY_CONFIG['LEGACY_PBKDF2_THRESHOLD']
            
        # If we can't determine, assume it's legacy for safety
        return True
        
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        # If we can't parse it, assume it's legacy
        return True


def get_encryption_strength_info(encrypted_data_hex: str) -> dict:
    """
    Get information about the cryptographic strength of encrypted data.
    
    Args:
        encrypted_data_hex: Hexadecimal encoded encrypted keyfile data
        
    Returns:
        Dictionary with encryption strength information
    """
    try:
        json_data = json.loads(binascii.unhexlify(encrypted_data_hex).decode())
        crypto = json_data.get('crypto', {})
        kdf = crypto.get('kdf')
        kdfparams = crypto.get('kdfparams', {})
        security_version = json_data.get('security_version', 1)
        
        info = {
            'kdf': kdf,
            'security_version': security_version,
            'is_legacy': is_legacy_encryption(encrypted_data_hex),
            'salt_size': len(binascii.unhexlify(kdfparams.get('salt', ''))) if kdfparams.get('salt') else 0,
        }
        
        if kdf == 'scrypt':
            info.update({
                'work_factor': kdfparams.get('n', 0),
                'r': kdfparams.get('r', 0),
                'p': kdfparams.get('p', 0),
                'strength_level': 'STRONG' if kdfparams.get('n', 0) >= SECURITY_CONFIG['SCRYPT_WORK_FACTOR'] else 'WEAK'
            })
        elif kdf == 'pbkdf2':
            info.update({
                'iterations': kdfparams.get('c', 0),
                'prf': kdfparams.get('prf', ''),
                'strength_level': 'STRONG' if kdfparams.get('c', 0) >= SECURITY_CONFIG['PBKDF2_ITERATIONS'] else 'WEAK'
            })
            
        return info
        
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError):
        return {
            'error': 'Cannot parse encrypted data',
            'is_legacy': True,
            'strength_level': 'UNKNOWN'
        }


def _create_v3_keyfile_json(message_to_encrypt, password, kdf="scrypt", work_factor=None):
    """
    Encrypt message by a given password with enhanced security parameters.
    
    Security improvements:
    - Default to scrypt (more secure than PBKDF2 against GPU attacks)
    - Increased work factors to meet 2024 security standards
    - 32-byte salt for enhanced security
    - Maintains backward compatibility with eth_keyfile format
    
    Most of this code is copied from eth_key_file.key_file, with security enhancements.
    """
    # Use enhanced salt size for better security
    salt = Random.get_random_bytes(SECURITY_CONFIG['SALT_SIZE'])

    if work_factor is None:
        # Use significantly stronger work factors for 2024 security standards
        if kdf == 'pbkdf2':
            work_factor = SECURITY_CONFIG['PBKDF2_ITERATIONS']
        elif kdf == 'scrypt':
            work_factor = SECURITY_CONFIG['SCRYPT_WORK_FACTOR']
        else:
            work_factor = get_default_work_factor_for_kdf(kdf)

    if kdf == 'pbkdf2':
        derived_key = _pbkdf2_hash(
            password,
            hash_name='sha256',
            salt=salt,
            iterations=work_factor,
            dklen=DKLEN,
        )
        kdfparams = {
            'c': work_factor,
            'dklen': DKLEN,
            'prf': 'hmac-sha256',
            'salt': encode_hex_no_prefix(salt),
        }
    elif kdf == 'scrypt':
        derived_key = _scrypt_hash(
            password,
            salt=salt,
            buflen=DKLEN,
            r=SCRYPT_R,
            p=SCRYPT_P,
            n=work_factor,
        )
        kdfparams = {
            'dklen': DKLEN,
            'n': work_factor,
            'r': SCRYPT_R,
            'p': SCRYPT_P,
            'salt': encode_hex_no_prefix(salt),
        }
    else:
        raise NotImplementedError("KDF not implemented: {0}".format(kdf))

    # Generate cryptographically secure IV
    iv = big_endian_to_int(Random.get_random_bytes(16))
    encrypt_key = derived_key[:16]
    ciphertext = encrypt_aes_ctr(message_to_encrypt, encrypt_key, iv)
    mac = keccak(derived_key[16:32] + ciphertext)

    return {
        'crypto': {
            'cipher': 'aes-128-ctr',
            'cipherparams': {
                'iv': encode_hex_no_prefix(iv.to_bytes((iv.bit_length() + 7) // 8 or 1, "big")),
            },
            'ciphertext': encode_hex_no_prefix(ciphertext),
            'kdf': kdf,
            'kdfparams': kdfparams,
            'mac': encode_hex_no_prefix(mac),
        },
        'version': 3,
        'alias': '',
        'security_version': SECURITY_CONFIG['SECURITY_VERSION'],  # Track security improvements for future migrations
    }
