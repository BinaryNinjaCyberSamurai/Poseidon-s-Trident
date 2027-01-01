import pytest
import encryption


def test_encrypt_decrypt_roundtrip():
    key = encryption.generate_key()
    message = "hacktoberfest"
    token = encryption.encrypt_message(message, key)
    decrypted = encryption.decrypt_message(token, key)
    assert decrypted == message


def test_wrong_key_and_changed_data_are_refused():
    key = encryption.generate_key()
    token = encryption.encrypt_message("hacktoberfest", key)
    with pytest.raises(encryption.EncryptionError):
        encryption.decrypt_message(token, encryption.generate_key())
    with pytest.raises(encryption.EncryptionError):
        encryption.decrypt_message(token[:-4] + b"AAAA", key)


def test_passphrase_roundtrip_gives_a_new_result_every_time():
    first = encryption.encrypt_text("Ahoy ⚓", "anchor chain locker")
    second = encryption.encrypt_text("Ahoy ⚓", "anchor chain locker")
    assert first != second and "Ahoy" not in first
    wrapped = "\n".join(first[i : i + 40] for i in range(0, len(first), 40))
    assert encryption.decrypt_text(wrapped, "anchor chain locker") == "Ahoy ⚓"


@pytest.mark.parametrize("text", ["", "hello", "aGVsbG8=", "%%%", "é"])
def test_things_trident_did_not_encrypt_are_refused(text):
    with pytest.raises(encryption.EncryptionError):
        encryption.decrypt_text(text, "anchor chain locker")


def test_short_passphrases_are_refused():
    with pytest.raises(encryption.EncryptionError, match="12 characters"):
        encryption.encrypt_text("x", "short")


def test_command_line(tmp_path, monkeypatch, capsys):
    plain = tmp_path / "plan.txt"
    plain.write_text("Sail at dawn")
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "anchor chain locker")
    assert encryption.main(["encrypt", str(plain)]) == 0
    plain.unlink()
    assert encryption.main(["decrypt", str(plain) + ".trident"]) == 0
    assert plain.read_text() == "Sail at dawn"
    assert encryption.main(["decrypt", str(plain) + ".trident"]) == 1
    assert "already exists" in capsys.readouterr().err
