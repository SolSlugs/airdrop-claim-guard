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
TOKEN_2022 = Pubkey.from_string("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
SYSTEM = Pubkey.default()


def keccak256(data: bytes) -> bytes:
    """Minimal pure-Python Keccak-256 (0x01 padding) for test PDA derivation."""
    rc = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    ]
    rot = [
        [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
        [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
    ]
    mask = (1 << 64) - 1
    rol = lambda x, n: ((x << n) | (x >> (64 - n))) & mask
    rate = 136
    padded = bytearray(data) + b"\x01"
    padded += bytes((rate - (len(padded) % rate)) % rate)
    padded[-1] ^= 0x80
    s = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            s[i % 5][i // 5] ^= struct.unpack_from("<Q", block, i * 8)[0]
        for r in range(24):
            c = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rol(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rol(s[x][y], rot[x][y])
            for x in range(5):
                for y in range(5):
                    s[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y] & mask) & b[(x + 2) % 5][y])
            s[0][0] ^= rc[r]
    out = bytearray()
    for i in range(4):
        out.extend(struct.pack("<Q", s[i % 5][i // 5]))
    return bytes(out)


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

    def nft_stream_claim(
        self,
        *,
        amount=1000,
        mint_nft=1,
        slot=None,
        authority=bytes(32),
        stream_slot=None,
        stream_authority=bytes(32),
        tamper_preset=False,
        wrong_stream_pda=False,
        wrong_binding_nft=False,
        error=None,
    ):
        distributor = Pubkey.new_unique()
        claim_root = Pubkey.new_unique()
        merkle_root = hashlib.sha256(b"solstice-test-merkle-root").digest()
        self.vm.set_account(distributor, Account(10_000_000, bytes(171), MOCK))
        claim_root_data = bytes(8) + bytes(distributor) + merkle_root + bytes(260)
        self.vm.set_account(claim_root, Account(10_000_000, claim_root_data, MOCK))

        stream_id = keccak256(bytes(distributor) + merkle_root + bytes(self.claimant.pubkey()))
        stream_pda, stream_bump = Pubkey.find_program_address([b"Stream", stream_id], MOCK)
        binding_pda, binding_bump = Pubkey.find_program_address([b"NftBinding", stream_id], MOCK)
        preset = Pubkey.new_unique()
        nft_mint = Pubkey.new_unique()
        nft_token = Pubkey.new_unique()
        stream_token = Pubkey.new_unique()
        claim_status = Pubkey.new_unique()
        fee_cfg = Pubkey.new_unique()
        base = Pubkey.new_unique()

        preset_data = b"stream-preset-v1" + bytes(150)
        self.vm.set_account(preset, Account(10_000_000, preset_data, MOCK))

        stream_disc = hashlib.sha256(b"account:Stream").digest()[:8]
        stream_data = (
            stream_disc
            + bytes(32)
            + bytes(self.mint)
            + bytes(32)
            + struct.pack("<Q", amount if amount > 0 else 1)
            + bytes(256 - 112)
        )
        self.vm.set_account(stream_pda, Account(10_000_000, stream_data, MOCK))

        binding_disc = hashlib.sha256(b"account:NftBinding").digest()[:8]
        bound_mint = Pubkey.new_unique() if wrong_binding_nft else nft_mint
        binding_data = binding_disc + bytes(bound_mint) + bytes([binding_bump])
        self.vm.set_account(binding_pda, Account(10_000_000, binding_data, MOCK))

        nft_mint_data = (
            struct.pack("<I", 1) + bytes(self.authority)
            + struct.pack("<QBB", 0, 0, 1)
            + bytes(36)
        )
        self.vm.set_account(nft_mint, Account(10_000_000, nft_mint_data, TOKEN_2022))

        nft_token_data = (
            bytes(nft_mint) + bytes(self.claimant.pubkey())
            + struct.pack("<Q", 0) + bytes(36) + b"\x01" + bytes(56)
        )
        self.vm.set_account(nft_token, Account(10_000_000, nft_token_data, TOKEN_2022))

        stream_token_data = (
            bytes(self.mint) + bytes(stream_pda)
            + struct.pack("<Q", 0) + bytes(36) + b"\x01" + bytes(56)
        )
        self.vm.set_account(stream_token, Account(10_000_000, stream_token_data, TOKEN))

        used_stream = Pubkey.new_unique() if wrong_stream_pda else stream_pda
        if wrong_stream_pda:
            self.vm.set_account(used_stream, Account(10_000_000, stream_data, MOCK))

        expected_preset = (b"X" + preset_data[1:]) if tamper_preset else preset_data
        policy = hashlib.sha256(
            b"airdrop-guard-v4"
            + struct.pack("<Q", self.slot if slot is None else slot)
            + authority
            + struct.pack("<H", len(self.invariant))
            + self.invariant
            + struct.pack("<Q", self.slot if stream_slot is None else stream_slot)
            + stream_authority
            + struct.pack("<H", len(expected_preset))
            + expected_preset
        ).digest()

        data = (
            struct.pack("<BHHHH", 4, 6, len(self.invariant), 0, len(preset_data))
            + policy
            + struct.pack("<BB", stream_bump, binding_bump)
            + struct.pack("<QB", amount, mint_nft)
        )
        ro = lambda key: AccountMeta(key, False, False)
        rw = lambda key: AccountMeta(key, False, True)
        signer = AccountMeta(self.claimant.pubkey(), True, True)
        accounts = [
            # 3 fixed guard accounts
            ro(MOCK), ro(self.programdata), ro(self.programdata),
            # 24 Clique nft_bound_stream CPI accounts
            rw(distributor), signer, signer, rw(self.vault), rw(self.received), rw(claim_status),
            ro(claim_root), ro(fee_cfg), ro(self.campaign), rw(base), ro(SYSTEM), ro(TOKEN),
            ro(preset), ro(MOCK), rw(used_stream), rw(binding_pda), rw(nft_mint), rw(nft_token),
            ro(self.mint), rw(stream_token), ro(TOKEN_2022), ro(SYSTEM), ro(SYSTEM), ro(self.authority),
        ]
        watched = [self.vault, stream_token, nft_token]
        before = [self.vm.get_account(key) for key in watched]
        ix = Instruction(GUARD, data, accounts)
        message = Message.new_with_blockhash([ix], self.claimant.pubkey(), self.vm.latest_blockhash())
        result = self.vm.send_transaction(Transaction([self.claimant], message, self.vm.latest_blockhash()))
        if error is not None:
            self.assertIsInstance(result, FailedTransactionMetadata, str(result))
            self.assertEqual(json.loads(result.err().to_json()), [0, error])
            self.assertEqual(before, [self.vm.get_account(key) for key in watched], "Rejected v4 claim must roll back")
        else:
            self.assertNotIsInstance(result, FailedTransactionMetadata, str(result))
            vault_bal = struct.unpack_from("<Q", self.vm.get_account(self.vault).data, 64)[0]
            stream_bal = struct.unpack_from("<Q", self.vm.get_account(stream_token).data, 64)[0]
            nft_bal = struct.unpack_from("<Q", self.vm.get_account(nft_token).data, 64)[0]
            self.assertEqual((vault_bal, stream_bal, nft_bal), (1000 - amount, amount, 1))

    def test_v4_nft_stream_claim_succeeds(self):
        self.nft_stream_claim()

    def test_v4_nft_stream_claim_checks_policy_pins(self):
        self.nft_stream_claim(slot=self.slot + 1, error=23)
        self.nft_stream_claim(authority=bytes(Pubkey.new_unique()), error=23)
        self.nft_stream_claim(stream_slot=self.slot + 1, error=23)
        self.nft_stream_claim(stream_authority=bytes(Pubkey.new_unique()), error=23)
        self.nft_stream_claim(tamper_preset=True, error=23)

    def test_v4_nft_stream_claim_checks_pdas_binding_nft_and_tokens(self):
        self.nft_stream_claim(wrong_stream_pda=True, error=25)
        self.nft_stream_claim(wrong_binding_nft=True, error=26)
        self.nft_stream_claim(mint_nft=0, error=27)
        self.nft_stream_claim(mint_nft=2, error=27)
        self.nft_stream_claim(amount=0, error=11)


if __name__ == "__main__":
    unittest.main(verbosity=2)
