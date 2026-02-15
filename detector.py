# Detector
from scapy.all import Dot11Deauth, EAPOL, sniff
import json
from logger import Logger
from preventer import Preventer

class Detector:
    def __init__(self):
        with open("config.json") as f:
            self.config = json.load(f)

        self.deauth_count = {}
        self.bruteforce_attempts = {}
        self.logger = Logger()
        self.preventer = Preventer()

    def detect_deauth(self, pkt):
        if pkt.haslayer(Dot11Deauth):
            mac = pkt.addr2
            self.deauth_count[mac] = self.deauth_count.get(mac, 0) + 1

            if self.deauth_count[mac] >= self.config["DEAUTH_THRESHOLD"]:
                self.logger.log("Deauthentication Attack", mac, "High deauth frame count")
                self.preventer.handle_attack("DEAUTH", mac)

    def detect_bruteforce(self, pkt):
        if pkt.haslayer(EAPOL):
            mac = pkt.addr2
            self.bruteforce_attempts[mac] = self.bruteforce_attempts.get(mac, 0) + 1

            if self.bruteforce_attempts[mac] >= self.config["BRUTEFORCE_THRESHOLD"]:
                self.logger.log("Brute Force", mac, "Repeated authentication failures")
                self.preventer.handle_attack("BRUTEFORCE", mac)

    def start(self, interface="Wi-Fi"):
        sniff(prn=self.process_packet, store=False)

    def process_packet(self, pkt):
        self.detect_deauth(pkt)
        self.detect_bruteforce(pkt)
