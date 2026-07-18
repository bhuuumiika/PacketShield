@echo off
:: PacketShield Environment Launcher
:: Sets up a local directory for Scapy cache to prevent permission errors on Windows systems.

set XDG_CACHE_HOME=%~dp0.cache
python packetshield.py %*
