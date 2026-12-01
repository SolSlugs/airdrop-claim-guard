"""Run the release ELF, SHA256 syscall and nested token CPIs in solders==0.29.0.

All accounts and signing keys are ephemeral. No RPC or production key is used.
"""
import hashlib
import json
import struct
import unittest
from pathlib import Path

from solders.account import Account
from solders.instruction import AccountMeta, Instruction
from solders.keypair import Keypair
from solders.litesvm import LiteSVM
from solders.message import Message
from solders.pubkey import Pubkey
from solders.transaction import Transaction
from solders.transaction_metadata import FailedTransactionMetadata

ROOT = Path(__file__).resolve().parents[1]
GUARD = Pubkey.from_string("BhGYtNNyQEkdJ6Bd7X5wJzpeXvZw8PqjjsaF3MemoqV9")
MOCK = Pubkey.from_string("GravRS8X2K5CpqKjugiZRSjUBv7yE52DM3iErfMEXsJg")
TOKEN = Pubkey.from_string("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
SYSTEM = Pubkey.default()


class SbpfV3Tests(unittest.TestCase):
    def setUp(self):
        self.vm = LiteSVM()
        for program, name in [(GUARD, "airdrop_claim_guard"), (MOCK, "mock_airdrop")]:
            elf = ROOT / f"target/deploy/{name}.so"
            self.assertEqual(struct.unpack_from("<I", elf.read_bytes(), 48)[0], 3)
            self.vm.add_program_from_file(program, elf)
        self.programdata = Pubkey.from_bytes(self.vm.get_account(MOCK).data[4:36])
        self.slot = struct.unpack_from("<Q", self.vm.get_account(self.programdata).data, 4)[0]
        self.claimant = Keypair()
        self.vm.airdrop(self.claimant.pubkey(), 10_000_000_000)
        self.mint, self.vault, self.received, self.partner, self.campaign = [Pubkey.new_unique() for _ in range(5)]
        self.authority, _ = Pubkey.find_program_address([b"vault", bytes(self.mint)], MOCK)
        mint_data = bytes(36) + struct.pack("<QBB", 1000, 6, 1) + bytes(36)
        self.vm.set_account(self.mint, Account(10_000_000, mint_data, TOKEN))
        for address, owner, amount in [(self.vault, self.authority, 1000),
                                       (self.received, self.claimant.pubkey(), 0),
                                       (self.partner, Pubkey.new_unique(), 0)]:
            data = bytes(self.mint) + bytes(owner) + struct.pack("<Q", amount) + bytes(36) + b"\x01" + bytes(56)
            self.vm.set_account(address, Account(10_000_000, data, TOKEN))
        self.invariant = b"allocation-v1"
        self.vm.set_account(self.campaign, Account(10_000_000, b"prefix" + self.invariant, MOCK))
        self.vm.set_account(self.authority, Account(10_000_000, b"", SYSTEM))

    def claim(self, *, bps=0, amount=1000, slot=None, authority=bytes(32), digest=None, error=None):
        data = (struct.pack("<BHQ", 2, bps, self.slot if slot is None else slot) + authority
                + struct.pack("<II", 6, len(self.invariant))
                + (hashlib.sha256(self.invariant).digest() if digest is None else digest)
                + struct.pack("<Q", amount))
        ro = lambda key: AccountMeta(key, False, False)
        rw = lambda key: AccountMeta(key, False, True)
        signer = AccountMeta(self.claimant.pubkey(), True, True)
        accounts = [signer, ro(MOCK), ro(self.programdata), ro(self.campaign), ro(self.mint),
                    rw(self.received), rw(self.partner), ro(TOKEN),
                    signer, rw(self.vault), rw(self.received), ro(self.mint), ro(self.authority), ro(TOKEN)]
        watched = [self.vault, self.received, self.partner, self.campaign]
        before = [self.vm.get_account(key) for key in watched]
        ix = Instruction(GUARD, data, accounts)
        message = Message.new_with_blockhash([ix], self.claimant.pubkey(), self.vm.latest_blockhash())
        result = self.vm.send_transaction(Transaction([self.claimant], message, self.vm.latest_blockhash()))
        if error is not None:
            self.assertIsInstance(result, FailedTransactionMetadata, str(result))
            self.assertEqual(json.loads(result.err().to_json()), [0, error])
            self.assertEqual(before, [self.vm.get_account(key) for key in watched], "Rejected claim must roll back")
        else:
            self.assertNotIsInstance(result, FailedTransactionMetadata, str(result))
            balances = [struct.unpack_from("<Q", self.vm.get_account(key).data, 64)[0]
                        for key in [self.vault, self.received, self.partner]]
            fee = amount * bps // 10000
            self.assertEqual(balances, [1000 - amount, amount - fee, fee])

    def test_claim_without_fee(self):
        self.claim()

    def test_claim_with_maximum_partner_fee(self):
        self.claim(bps=2500)

    def test_partner_fee_rounds_down(self):
        self.claim(bps=10, amount=999)

    def test_deployment_slot_pin(self):
        self.claim(slot=self.slot + 1, error=5)

    def test_upgrade_authority_pin(self):
        self.claim(authority=bytes(Pubkey.new_unique()), error=6)

    def test_campaign_hash_pin(self):
        self.claim(digest=bytes(32), error=8)

    def test_empty_claim_rolls_back(self):
        self.claim(amount=0, error=11)

    def test_excess_partner_fee_rejected(self):
        self.claim(bps=2501, error=1)

    def escrow_claim(
        self,
        *,
        bps=0,
        amount=1000,
        slot=None,
        authority=bytes(32),
        digest=None,
        escrow_slot=None,
        escrow_authority=bytes(32),
        locker_digest=None,
        escrow_claimant=None,
        error=None,
    ):
        locker = Pubkey.new_unique()
        escrow = Pubkey.new_unique()
        escrow_token = Pubkey.new_unique()
        locker_invariant = b"jupiter-locker-params-v1"
        self.vm.set_account(locker, Account(10_000_000, bytes(89) + locker_invariant + bytes(16), MOCK))
        escrow_disc = hashlib.sha256(b"account:Escrow").digest()[:8]
        escrow_owner = self.claimant.pubkey() if escrow_claimant is None else escrow_claimant
        escrow_data = (
            escrow_disc
            + bytes(locker)
            + bytes(escrow_owner)
            + b"\xfe"
            + bytes(escrow_token)
            + bytes(57)
        )
        self.vm.set_account(escrow, Account(10_000_000, escrow_data, MOCK))
        escrow_token_data = bytes(self.mint) + bytes(escrow) + struct.pack("<Q", 0) + bytes(36) + b"\x01" + bytes(56)
        self.vm.set_account(escrow_token, Account(10_000_000, escrow_token_data, TOKEN))

        data = (
            struct.pack("<BHQ", 3, bps, self.slot if slot is None else slot)
            + authority
            + struct.pack("<II", 6, len(self.invariant))
            + (hashlib.sha256(self.invariant).digest() if digest is None else digest)
            + struct.pack("<Q", self.slot if escrow_slot is None else escrow_slot)
            + escrow_authority
            + struct.pack("<II", 89, len(locker_invariant))
            + (hashlib.sha256(locker_invariant).digest() if locker_digest is None else locker_digest)
            + struct.pack("<Q", amount)
        )
        ro = lambda key: AccountMeta(key, False, False)
        rw = lambda key: AccountMeta(key, False, True)
        signer = AccountMeta(self.claimant.pubkey(), True, True)
        accounts = [
            signer, ro(MOCK), ro(self.programdata), ro(self.campaign), ro(self.mint),
            ro(MOCK), ro(self.programdata), ro(locker), ro(escrow), rw(escrow_token), ro(TOKEN),
            signer, rw(self.vault), rw(escrow_token), ro(self.mint), ro(self.authority), ro(TOKEN),
        ]
        watched = [self.vault, escrow_token, self.campaign]
        before = [self.vm.get_account(key) for key in watched]
        ix = Instruction(GUARD, data, accounts)
        message = Message.new_with_blockhash([ix], self.claimant.pubkey(), self.vm.latest_blockhash())
        result = self.vm.send_transaction(Transaction([self.claimant], message, self.vm.latest_blockhash()))
        if error is not None:
            self.assertIsInstance(result, FailedTransactionMetadata, str(result))
            self.assertEqual(json.loads(result.err().to_json()), [0, error])
            self.assertEqual(before, [self.vm.get_account(key) for key in watched], "Rejected escrow claim must roll back")
        else:
            self.assertNotIsInstance(result, FailedTransactionMetadata, str(result))
            balances = [struct.unpack_from("<Q", self.vm.get_account(key).data, 64)[0]
                        for key in [self.vault, escrow_token]]
            self.assertEqual(balances, [1000 - amount, amount])

    def test_v3_escrow_claim_succeeds(self):
        self.escrow_claim()

    def test_v3_escrow_claim_rejects_partner_fee(self):
        self.escrow_claim(bps=10, error=1)

    def test_v3_escrow_claim_checks_escrow_slot_and_authority_pins(self):
        self.escrow_claim(escrow_slot=self.slot + 1, error=16)
        self.escrow_claim(escrow_authority=bytes(Pubkey.new_unique()), error=17)

    def test_v3_escrow_claim_checks_locker_invariant_and_escrow_owner(self):
        self.escrow_claim(locker_digest=bytes(32), error=19)
        self.escrow_claim(escrow_claimant=Pubkey.new_unique(), error=20)

    def test_v3_escrow_empty_claim_rolls_back(self):
        self.escrow_claim(amount=0, error=11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
