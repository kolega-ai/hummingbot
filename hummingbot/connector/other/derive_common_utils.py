from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING

from eth_abi.abi import encode
from hexbytes import HexBytes
from web3 import Account, Web3

from hummingbot.connector.derivative.derive_perpetual.derive_perpetual_web_utils import decimal_to_big_int

if TYPE_CHECKING:
    from eth_account import Account as EthAccount


@dataclass
class ModuleData:
    def to_abi_encoded(self):
        pass

    def to_json(self):
        pass


@dataclass
class TradeModuleData(ModuleData):
    asset_address: str
    sub_id: int
    limit_price: Decimal
    amount: Decimal
    max_fee: Decimal
    recipient_id: int
    is_bid: bool

    def to_abi_encoded(self):
        return encode(
            ["address", "uint", "int", "int", "uint", "uint", "bool"],
            [
                Web3.to_checksum_address(self.asset_address),
                self.sub_id,
                decimal_to_big_int(self.limit_price),
                decimal_to_big_int(self.amount),
                decimal_to_big_int(self.max_fee),
                self.recipient_id,
                self.is_bid,
            ],
        )

    def to_json(self):
        return {
            "limit_price": str(self.limit_price),
            "amount": str(self.amount),
            "max_fee": str(self.max_fee),
        }


@dataclass
class SignedAction:
    subaccount_id: int
    owner: str
    signer: str
    signature_expiry_sec: int
    nonce: int
    module_address: str
    module_data: ModuleData
    DOMAIN_SEPARATOR: str
    ACTION_TYPEHASH: str
    signature: str = ""
    """
    Used to sign and validate actions.

    :param subaccount_id: The subaccount id of the user.
    :param owner: The owner of the account on the v2 protocol (not the session key).
    :param signer: The signer of the action - can be the owner or a session key.
    :param signature_expiry_sec: The expiry time of the signature in seconds. Must be >5min from now.
    :param nonce: Unique nonce defined as <UTC_timestamp in ms><random_number_up_to_6_digits> (e.g. 1695836058725001, where 001 is the random number).
    :param module_address: The contract address of the module. Refer to Protocol Constants table in docs.derive.xyz.
    :param module_data: Data defined by the specific protocol module (e.g. for orders use module_data.trade.TradeModuleData).
    :param DOMAIN_SEPARATOR: The domain separator of the protocol. Refer to Protocol Constants table in docs.derive.xyz.
    :param ACTION_TYPEHASH: The typehash of the action. Refer to Protocol Constants table in docs.derive.xyz.
    :param signature: The signature of the action. Use sign(account_object) to generate the signature securely.
    """

    def sign(self, signer_account: "EthAccount") -> str:
        """
        Sign the action using a Web3 Account object.
        
        This method securely signs the typed data hash without exposing
        the private key as a string parameter. This addresses CWE-522
        by eliminating potential private key exposure through logging,
        memory dumps, or improper key handling.
        
        Args:
            signer_account: A Web3 Account object containing the signing key.
                          Use Web3().eth.account.from_key(private_key) to create one.
            
        Returns:
            str: Hex-encoded signature
            
        Raises:
            TypeError: If signer_account is not a valid Account object
            ValueError: If the account cannot sign (e.g., address-only account)
            
        Security Note:
            This method requires a Web3 Account object instead of a raw private key
            to prevent potential key exposure. Never pass raw private keys as strings.
        """
        # Validate input type to ensure secure usage
        if not hasattr(signer_account, 'address') or not hasattr(signer_account, 'key'):
            raise TypeError(
                f"Expected Web3 Account object with signing capability, got {type(signer_account).__name__}. "
                "Use Web3().eth.account.from_key(private_key) to create an Account object."
            )
        
        # Ensure the account has signing capability
        if signer_account.key is None:
            raise ValueError(
                "Account object must have a private key to sign. "
                "Address-only accounts cannot be used for signing operations."
            )
        
        try:
            # Sign the typed data hash using the secure Account object
            signature = signer_account.unsafe_sign_hash(self._to_typed_data_hash())
            self.signature = signature.signature.hex()
            return self.signature
        except Exception as e:
            # Avoid exposing any key material in error messages
            raise RuntimeError(f"Failed to sign action: {type(e).__name__}") from e

    def to_json(self):
        return {
            "subaccount_id": self.subaccount_id,
            "nonce": self.nonce,
            "signer": self.signer,
            "signature_expiry_sec": self.signature_expiry_sec,
            "signature": self.signature,
            **self.module_data.to_json(),
        }

    def validate_signature(self):
        data_hash = self._to_typed_data_hash()
        recovered = Account._recover_hash(
            data_hash.hex(),
            signature=HexBytes(self.signature),
        )

        if recovered.lower() != self.signer.lower():
            raise ValueError("Invalid signature. Recovered signer does not match expected signer.")

    @property
    def domain_separator(self) -> bytes:
        try:
            return bytes.fromhex(self.DOMAIN_SEPARATOR[2:])
        except ValueError:
            raise ValueError(
                "Unable to extract bytes from DOMAIN_SEPARATOR. Ensure value is copied from Protocol Constants in docs.derive.xyz."
            )

    @property
    def action_typehash(self) -> bytes:
        try:
            return bytes.fromhex(self.ACTION_TYPEHASH[2:])
        except ValueError:
            raise ValueError(
                "Unable to extract bytes from ACTION_TYPEHASH. Ensure value is copied from Protocol Constants in docs.derive.xyz."
            )

    def _to_typed_data_hash(self) -> HexBytes:
        encoded_typed_data_hash = "".join(["0x1901", self.DOMAIN_SEPARATOR[2:], self._get_action_hash().hex()])
        return Web3.keccak(hexstr=encoded_typed_data_hash)

    def _get_action_hash(self) -> HexBytes:
        return Web3.keccak(
            encode(
                [
                    "bytes32",
                    "uint",
                    "uint",
                    "address",
                    "bytes32",
                    "uint",
                    "address",
                    "address",
                ],
                [
                    self.action_typehash,
                    self.subaccount_id,
                    self.nonce,
                    Web3.to_checksum_address(self.module_address),
                    Web3.keccak(self.module_data.to_abi_encoded()),
                    self.signature_expiry_sec,
                    Web3.to_checksum_address(self.owner),
                    Web3.to_checksum_address(self.signer),
                ],
            )
        )
