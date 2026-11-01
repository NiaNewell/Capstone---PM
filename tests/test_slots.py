## official test file for slots
    # This file tests:
    # - all three slots unwrap 
    # - a single factor doesnt unwrap
    # - swapped slots are rejected 

    
import json, base64, os
import pytest
from cryptography.exceptions import InvalidTag
import auth.slots as slots
from crypto.crypto_utils import derive_kek, unwrap

@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.setattr(slots, "n", 2**10)  # fast KDF for tests
    monkeypatch.setattr(slots, "MASTER_JSON", str(tmp_path / "master.json"))
    vk, us = os.urandom(32), os.urandom(32)
    slots.rewrite_slots(vk, "Testpass1!", us, "recoverykey", "now")
    master = json.load(open(tmp_path / "master.json"))
    return vk, us, master


def try_unwrap(master, slot_name, f1, f2, aad=None):
    slot = master["slots"][slot_name]
    kdf = master["kdf"]
    salt = base64.b64decode(slot["salt"])
    kek = derive_kek(f1, f2, salt, kdf["n"], kdf["r"], kdf["p"])
    return unwrap(kek, base64.b64decode(slot["wrapped_key"]), aad or slot["aad"])


def test_each_slot(setup):
    vk, us, m = setup
    mp, rk = b"Testpass1!", b"recoverykey"
    assert try_unwrap(m, "normal", mp, us) == vk
    assert try_unwrap(m, "lost_password", rk, us) == vk
    assert try_unwrap(m, "lost_usb", rk, mp) == vk


def test_wrong_factor(setup): #Should fail
    vk, us, m = setup
    with pytest.raises(InvalidTag):
        try_unwrap(m, "normal", b"wrongpass", us)
    with pytest.raises(InvalidTag):
        try_unwrap(m, "lost_usb", b"recoverykey", b"wrongpass")


def test_slot_cannot_be_relabelled(setup):
    vk, us, m = setup
    with pytest.raises(InvalidTag):
        try_unwrap(m, "normal", b"Testpass1!", us, aad="slot:lost_usb:v2")