"""Tests for local chat history storage."""
import tempfile
import time

import pytest

import config.settings as settings
from src.storage.chat_history import ChatHistory, StoredMessage

HISTORY_TEST_PASSWORD = "history-test-password"


@pytest.fixture
def temp_settings():
    """Temporarily redirect DATA_DIR to a temp directory."""
    with tempfile.TemporaryDirectory() as tmpdir:
        original = settings.DATA_DIR
        settings.DATA_DIR = tmpdir
        yield
        settings.DATA_DIR = original


def test_chat_history_basic(temp_settings):
    """Test basic save/load of messages."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    
    msg1 = StoredMessage(1, True, "Hello!", 1000.0, "sent")
    msg2 = StoredMessage(2, False, "Hi there!", 1001.0, "received")
    
    history.append("bob", msg1)
    history.append("bob", msg2)
    
    loaded = history.load("bob")
    assert len(loaded) == 2
    assert loaded[0].text == "Hello!"
    assert loaded[0].mine is True
    assert loaded[1].text == "Hi there!"
    assert loaded[1].mine is False


def test_chat_history_persists_across_instances(temp_settings):
    """Test that messages persist when creating a new ChatHistory instance."""
    history1 = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    history1.append("bob", StoredMessage(1, True, "Hello!", 1000.0, "sent"))
    
    history2 = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    loaded = history2.load("bob")
    assert len(loaded) == 1
    assert loaded[0].text == "Hello!"


def test_chat_history_merge_server_messages_deduplicates(temp_settings):
    """Test that merge_server_messages deduplicates by server_id."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    
    # Pre-populate with a message that has a server_id
    history.append("bob", StoredMessage(1, False, "From server", 1000.0, "received", server_id="srv-123"))
    
    # Merge with server messages including the same one
    server_msgs = [
        {"id": "srv-123", "sender": "bob", "text": "From server"},
        {"id": "srv-456", "sender": "bob", "text": "New message"},
    ]
    merged = history.merge_server_messages("bob", server_msgs)
    
    # Should have 2 messages, not 3
    assert len(merged) == 2
    assert merged[0].server_id == "srv-123"
    assert merged[1].server_id == "srv-456"
    assert merged[1].text == "New message"


def test_chat_history_merge_updates_sending_status(temp_settings):
    """Test that merge updates 'sending' -> 'sent' status."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    
    # Local message in 'sending' state
    history.append("bob", StoredMessage(1, True, "My msg", 1000.0, "sending", server_id="srv-123"))
    
    # Server confirms it
    server_msgs = [{"id": "srv-123", "sender": "alice", "text": "My msg"}]
    merged = history.merge_server_messages("bob", server_msgs)
    
    assert merged[0].status == "sent"
    assert merged[0].error == ""


def test_chat_history_update_message_status(temp_settings):
    """Test updating message status."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    history.append("bob", StoredMessage(1, True, "Hello", 1000.0, "sending"))
    
    history.update_message_status("bob", 1, "sent")
    
    loaded = history.load("bob")
    assert loaded[0].status == "sent"


def test_chat_history_multiple_peers(temp_settings):
    """Test history for multiple peers."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    
    history.append("bob", StoredMessage(1, True, "To Bob", 1000.0, "sent"))
    history.append("carol", StoredMessage(1, True, "To Carol", 1001.0, "sent"))
    
    bob_msgs = history.load("bob")
    carol_msgs = history.load("carol")
    
    assert len(bob_msgs) == 1
    assert bob_msgs[0].text == "To Bob"
    assert len(carol_msgs) == 1
    assert carol_msgs[0].text == "To Carol"


def test_chat_history_list_peers(temp_settings):
    """Test listing peers with history."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    history.append("bob", StoredMessage(1, True, "Hi", 1000.0, "sent"))
    history.append("carol", StoredMessage(1, True, "Hi", 1001.0, "sent"))
    
    peers = history.list_peers()
    assert "bob" in peers
    assert "carol" in peers
    assert len(peers) == 2


def test_chat_history_delete_peer(temp_settings):
    """Test deleting a peer's history."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    history.append("bob", StoredMessage(1, True, "Hi", 1000.0, "sent"))
    
    assert len(history.load("bob")) == 1
    history.delete_peer("bob")
    assert len(history.load("bob")) == 0


def test_chat_history_get_stats(temp_settings):
    """Test statistics."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    history.append("bob", StoredMessage(1, True, "Hello Bob!", 1000.0, "sent"))
    history.append("bob", StoredMessage(2, False, "Hi Alice!", 1001.0, "received"))
    
    stats = history.get_stats()
    assert stats["username"] == "alice"
    assert stats["peers"] == 1
    assert stats["total_messages"] == 2
    assert stats["total_bytes"] > 0


def test_chat_history_special_chars_in_username(temp_settings):
    """Test that special characters in usernames are handled."""
    history = ChatHistory("alice", HISTORY_TEST_PASSWORD)
    # Peer with special chars
    history.append("bob.smith", StoredMessage(1, True, "Hi", 1000.0, "sent"))
    
    loaded = history.load("bob.smith")
    assert len(loaded) == 1
    
    # File should exist with safe name
    import os
    files = os.listdir(history.history_dir)
    assert any("bob.smith" in f or "bob_smith" in f for f in files)
