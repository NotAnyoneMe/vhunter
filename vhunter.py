#!/usr/bin/env python3
#
#  __      ____  __ _    _ _   _ _______ ______ _____
#  \ \    / /  \/  | |  | | \ | |__   __|  ____|  __ \
#   \ \  / /| \  / | |__| |  \| |  | |  | |__  | |__) |
#    \ \/ / | |\/| |  __  | . ` |  | |  |  __| |  _  /
#     \  /  | |  | | |  | | |\  |  | |  | |____| | \ \
#      \/   |_|  |_|_|  |_|_| \_|  |_|  |______|_|  \_\
#
#            Mobile / Termux Virtual-Host Hunter
#
# Original tool   : HostHunter (https://github.com/SpiderLabs/HostHunter)
# Original author : Andreas Georgiou (@superhedgy)
# Termux port &
# modifications   : Hasan (@MLBOR)
# Version         : v2.0-termux
#
# [+] Simple Usage Example:
#
#       $ python3 vhunter.py <target_ips.txt>
#
#       $ cat vhosts.csv

# Standard Python Libraries
import argparse
import sys
import os
import ssl
import socket
import signal
import platform
import ipaddress
import re
from datetime import datetime
from time import time, sleep
# External Python Libraries
from cryptography import x509 as cryptography_x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.backends import default_backend
import urllib3
import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

# Constants
__version__ = "v2.0-termux"
__author__ = "Hasan (@MLBOR)"
__original_tool__ = "HostHunter"
__original_author__ = "Andreas Georgiou (@superhedgy)"
# Hack to make things faster
socket.setdefaulttimeout(3)
global appsf
global vhostsf
global ipv6_enabled
ipv6_enabled=False
regx = "<li class=\"b_algo\"(.+?)</li>"
pattern_url = re.compile(r"https?://(www\.)?|(/.*)?")
pattern = re.compile(regx)
custom_headers = {
    "Accept": "*/*",
    "Accept-Encoding": "gzip, deflate",
    "Accept-Language": "en-GB,en-US;q=0.9,en;q=0.8",
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/83.0.4103.97 Safari/537.36",
}

# Fallback Cloudflare IP ranges, used if the live lists can't be fetched.
# (Current as of publishing - the live fetch from cloudflare.com/ips-v4 /
# ips-v6 is always tried first and used when it succeeds.)
CLOUDFLARE_IPV4_FALLBACK = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
]
CLOUDFLARE_IPV6_FALLBACK = [
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
    "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
    "2c0f:f248::/32",
]
cloudflare_networks = []  # populated by load_cloudflare_ranges()


# Fetches Cloudflare's current published IP ranges, falling back to the
# bundled list above if the request fails (no internet, blocked, etc.)
def load_cloudflare_ranges():
    global cloudflare_networks
    ranges = []
    try:
        for url in ("https://www.cloudflare.com/ips-v4",
                    "https://www.cloudflare.com/ips-v6"):
            r = requests.get(url, timeout=5)
            r.raise_for_status()
            ranges.extend(line.strip() for line in r.text.splitlines() if line.strip())
        if not ranges:
            raise ValueError("empty response")
    except Exception:
        ranges = CLOUDFLARE_IPV4_FALLBACK + CLOUDFLARE_IPV6_FALLBACK
        print("[!] Could not fetch live Cloudflare IP ranges, using bundled fallback list.")

    for cidr in ranges:
        try:
            cloudflare_networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue


# Checks whether an IP address falls within a known Cloudflare range
def is_cloudflare_ip(address):
    try:
        ip_obj = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip_obj in net for net in cloudflare_networks)


# Checks HTTP response headers for Cloudflare fingerprints (CF-RAY, Server
# header, cf-cache-status) as a backup to the IP-range check, since a
# hostname can sit behind Cloudflare even when scanning a backend/origin
# IP wouldn't show it, and vice versa.
def is_cloudflare_headers(hostx):
    try:
        resp = requests.get(
            "http://" + hostx.address,
            headers=custom_headers,
            timeout=5,
            allow_redirects=False,
            verify=False)
        server = resp.headers.get("Server", "").lower()
        if "cloudflare" in server:
            return True
        if "cf-ray" in {k.lower() for k in resp.headers.keys()}:
            return True
        if "cf-cache-status" in {k.lower() for k in resp.headers.keys()}:
            return True
    except Exception:
        pass
    return False


def initialise():
    global args
    # Argument Parser
    parser = argparse.ArgumentParser(
        description='[?] VHunter ' + __version__ + ' - Help Page',
        epilog="Maintainer: " + __author__ + " | Based on HostHunter by " + __original_author__)
    parser.add_argument(
        "-f",
        "--format",
        type=str,
        help="Choose between .CSV, .TXT, Nessus output file formats.",
        default="txt")
    parser.add_argument(
        "-o",
        "--output",
        help="Sets the path of the output file.",
        type=str,
        default="")
    parser.add_argument("-t", "--target", help="Hunt a Single IP.")
    parser.add_argument(
        "targets",
        nargs='?',
        help="Sets the path of the target IPs file.",
        type=str,
        default="")
    parser.add_argument(
        "-g",
        "--grab",
        help="Choose which SSL ports to actively scan. Default ports:  21/tcp, 25/tcp, 443/tcp, 993/tcp, 8443/tcp",
        type=str,
        default="21,25,443,993,8443")
    parser.add_argument(
        "-v",
        "--verify",
        help="Attempts to resolve IP Address",
        action="store_true",
        default=False)
    parser.add_argument(
        "-V",
        "--version",
        help="Displays the current version.",
        action="store_true",
        default=False)
    parser.add_argument(
        "-d",
        "--debug",
        help="Displays additional output and debugging information.",
        action="store_true",
        default=False)
    args = parser.parse_args()

    if len(sys.argv) < 2:
        print("\n[*] Error: No Arguments provided. ")
        print("Example Usage: python3 vhunter.py -t 8.8.8.8 -o vhosts.csv \n")
        exit()

    list_format=args.format.split(',')

    for type in list_format:
        if type.lower() != "txt" and type.lower() != "csv" and  type.lower()!= "nessus" and type.lower()!= "all":
            print("\n[*] Error:  Output File Format is not supported. Choose between 'txt' or 'csv' or 'Nessus' or all .\n")
            print("Example Usage: python3 vhunter.py targets.txt -f \"txt,csv,Nessus\" \n")
            exit()

    if args.version:
        print("VHunter version", __version__)
        print("Maintainer:", __author__)
        print("Based on", __original_tool__, "by", __original_author__,
              "(https://github.com/SpiderLabs/HostHunter)")
        exit()

    if args.target and args.targets:
        print(
            "\n[*] Error: Too many arguments! Either select single target or specify a list of targets.")
        print("Example Usage: python3 vhunter.py -t 8.8.8.8 -o vhosts.csv\n")
        exit()
    # Targets Input File
    if args.targets and not os.path.exists(args.targets):
        print("\n[*] Error: targets file", args.targets, "does not exist.\n")
        exit()

    if os.path.exists(args.output):
        print(
            "\n[?] {} file already exists, would you like to overwrite it?".format(
                args.output))
        answer = input("Answer with [Y]es or [N]o : ").lower()
        if (answer == 'yes' or answer == 'y'):
            pass
        else:
            exit()

    if ipv6_on():
        global ipv6_enabled
        ipv6_enabled=True
    else:
        ipv6_enabled=False

def read_targets():
    targets = []
    if args.target:
        targets.append(args.target)
    else:
        targets_fp = open(args.targets, "rt")  # Read File
        for target in targets_fp:
            targets.append(target)
        targets_fp.close()
    return targets


# Prints VHunter Banner
def display_banner():
    banner = (
        "\n  __      ____  __ _    _ _   _ _______ ______ _____  \n"
        "  \\ \\    / /  \\/  | |  | | \\ | |__   __|  ____|  __ \\ \n"
        "   \\ \\  / /| \\  / | |__| |  \\| |  | |  | |__  | |__) |\n"
        "    \\ \\/ / | |\\/| |  __  | . ` |  | |  |  __| |  _  / \n"
        "     \\  /  | |  | | |  | | |\\  |  | |  | |____| | \\ \\ \n"
        "      \\/   |_|  |_|_|  |_|_| \\_|  |_|  |______|_|  \\_\\ " +
        __version__ +
        "\n")

    print("%s" % banner)
    print("\n", " VHunter - Mobile Virtual Host Hunter ", __version__)
    print(" Maintainer     : ", __author__)
    print(" Based on       : ", __original_tool__, "by", __original_author__)
    print(" Upstream repo  : ", "https://github.com/SpiderLabs/HostHunter")
    print("\n" + "|" + "-" * 100 + "|", end="\n\n")
    if ipv6_enabled:
        print("[+] IPv6 Hunting is Enabled")
    else:
        print("[!] IPv6 Hunting is Disabled")

class target:
    def __init__(self, address):
        self.address = address
        self.hname = []
        self.apps = []
        self.ipv6 = False
        self.cloudflare = False

data_dict = {}


# Validate Input Targets
def validate(hostx):
    try:
        ip_obj = ipaddress.ip_address(hostx.address)
    except ValueError:
        print(
            "\n[*] \"",
            hostx.address,
            "\" is not a valid IPv4/IPv6 address and will be ignored.")
        return False

    if ip_obj.version == 6:
        hostx.ipv6 = True
    return True


## sslGrabber - IPv6
def sslGrabber6(hostx,port):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_OPTIONAL
    context.load_default_certs()
    conn = context.wrap_socket(socket.socket(socket.AF_INET6), server_hostname=hostx.address)
    conn.connect((hostx.address, port))
    cert = conn.getpeercert()
    return cert['subjectAltName'][0][1]


# sslGrabber Function
def sslGrabber(hostx, port):

    try:
        cert = ssl.get_server_certificate((hostx.address, port))
        cert_obj = cryptography_x509.load_pem_x509_certificate(
            cert.encode(), default_backend())

        # Get CN
        cert_hostname = ""
        cn_attrs = cert_obj.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn_attrs:
            cert_hostname = cn_attrs[0].value

        # Get SAN
        alt_names = []
        try:
            san_ext = cert_obj.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            alt_names = san_ext.value.get_values_for_type(cryptography_x509.DNSName)
        except cryptography_x509.ExtensionNotFound:
            pass

        # Add New HostNames to List
        if cert_hostname:
            for host in cert_hostname.split('\n'):
                if (host == "") or (host in hostx.hname):
                    pass
                else:
                    if args.debug == True:
                        print(host)
                    try:
                        host = host.replace('*.', '')
                    finally:
                        hostx.hname.append(host)
        for alt_name in alt_names:
            if (alt_name not in hostx.hname):
                hostx.hname.append(alt_name)
    except (urllib3.exceptions.ReadTimeoutError,
            requests.ConnectionError,
            urllib3.connection.ConnectionError,
            urllib3.exceptions.MaxRetryError,
            urllib3.exceptions.ConnectTimeoutError,
            urllib3.exceptions.TimeoutError,
            socket.error, socket.timeout,
            ValueError):
        pass


# analyze_header Function
def analyze_header(header, hostx):
    try:
        r2 = requests.get("http://" + hostx.address,
                          allow_redirects=False,
                          headers=custom_headers, timeout=5).text
        r2.close()
        if (r2.status_code in range(300, 400)):
            try:
                webapp = (r2.headers['Location'])
                hostx.apps.append(webapp)
                hn = pattern_url.sub('', webapp)

                if hn not in hostx.hname:
                    hostx.hname.append(hn)
            except BaseException:
                return
    except BaseException:
        return


# queryAPI Function
def queryAPI(url, hostx):
    try:
        r2 = requests.get(url + hostx.address, custom_headers).text
        if (r2.find("No DNS A records found") == -
            1) and (r2.find("API count exceeded") == -
                    1 and r2.find("error") == -
                    1):
            for host in r2.split('\n'):
                if (host == "") or (host in hostx.hname):
                    pass
                else:
                    hostx.hname.append(host)
        # Add API count exceed detection
        else:
            pass
    except (requests.exceptions.ConnectionError,
            urllib3.connection.ConnectionError,
            urllib3.exceptions.ConnectTimeoutError,
            urllib3.exceptions.MaxRetryError,
            urllib3.exceptions.TimeoutError, socket.error, socket.timeout):
        print("\n[*] Error: connecting with HackerTarget.com API")
    finally:
        sleep(0.5)


def reverseiplookup(hostx):
    try:
        rhostname = socket.gethostbyaddr(hostx.address)[0]
    except socket.error:
        return
    if (rhostname not in hostx.hname):
        hostx.hname.append(rhostname)
    return


# Capture SIGINT
def sig_handler(signal, frame):
    print("\n[!] HostHunter is shutting down!")
    try:
        driver.close()
        driver.quit()
        signal.pause()
    except BaseException:
        pass
    print("\n[!] See you soon...\n")
    sys.exit(0)


# Write Function
def write_results():
    base_path=""
    list_format=args.format.split(',')
    list_format=[format_type.lower() for format_type in list_format]
    # Output File Naming & Path
    if not args.output:
        base_path = "hh_"+ datetime.now().strftime("%d_%m_%Y-%H.%M.%S")
    appsf = open(args.output+base_path+".webapps", "wt")  # Write File
    vhostsf = open(args.output+base_path+".vhosts", "wt")
    vhostsf_csv = open(args.output+base_path+".vhosts.csv", "wt")
    nessusf = open(args.output+base_path+".nessus", 'wt')

    for format in list_format:
        match format:
            case "csv":
                # Write Header in CSV File
                vhostsf_csv.write(
                    "\"" +
                    "IP Address" +
                    "\",\"" +
                    "Port/Protocol" +
                    "\",\"" +
                    "Domains" +
                    "\",\"" +
                    "Operating System" +
                    "\",\"" +
                    "OS Version" +
                    "\",\"" +
                    "Notes" +
                    "\"\n")  # vhosts.csv Header
                    # Merging the lists prooved Faster than list iterations
                for item in data_dict:
                    cf_note = "Cloudflare" if data_dict[item].cloudflare else ""
                    for host in data_dict[item].hname:
                        hostnames = ','.join(data_dict[item].hname)
                        row = "\"" + data_dict[item].address + "\"," + "\"443/tcp\"" + \
                        "," + "\"" + hostnames + "\",\"\",\"\",\"" + cf_note + "\"" + "\n"
                    vhostsf_csv.write(row)
            case "nessus":
                # Nessus Function  - Generates IP/Hostname pairs in Nessus tool format.
                for item in data_dict:
                    for host in data_dict[item].hname:
                        row = host + "[" + data_dict[item].address + "], "
                        nessusf.write(row)
                    if not data_dict[item].hname:
                        nessusf.write(data_dict[item].address)
                    nessusf.close()

            case "txt":
                for item in data_dict:
                    for hname in data_dict[item].hname:
                        vhostsf.write(hname + "\n")
                    vhostsf.close()

    # Write Results in TXT File
    for item in data_dict:
        #print(data_dict[item].address)


        if (data_dict[item].apps):
            apps = ','.join(data_dict[item].apps)
            row = "\"" + data_dict[item].address
            + "\"," + "\"" + apps + "\"" + "\n"
            appsf.write(row)
    # Write Results in HTML File


# stats Function - Prints Statistics cause metrics are fun
def stats(start_time,counter,target_list):
    print("\n" + "|" + "-" * 100 + "|", end="\n\n")
    print("  Hunting Completed!", end="\n\n")
    print("  Searched against",len(target_list),"targets",end="\n\n")
    if counter == 0:
        print("  0 hostname was discovered in %s sec" %
              (round(time() - start_time, 2)), end="\n\n")
    else:
        print("  %s hostnames were discovered in %s sec" %
              (counter, round(time() - start_time, 2)), end="\n\n")
    print("|" + "-" * 100 + "|")

# verify  Function - Attempts to Verify Target IP Matches Hostname
def verify(hostx):
    for item in hostx.hname:
        try:
            resolved = socket.gethostbyname_ex(item)
            if hostx.address in resolved[2]:
                print(item)
        except:
            continue

    return len(hostx.hname)

def ipv6_on():
    try:
        # Create a socket for IPv6 and connect to ipv6.google.com on port 80
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.connect(("ipv6.google.com", 443))
        return True
    except socket.error:
        return False
    finally:
        sock.close()

# Main Function
def main(argc, targets):
    counter = 0
    ports=args.grab.split(',')

    if args.debug == True:
        print("[!] Debug Mode: ON")

    for ip in targets:
        hostx = target(ip.replace("\n", ""))

        if validate(hostx):
            print("\n[+] Target: %s" % hostx.address)
        else:
            continue
        # Reverse DNS Lookup
        reverseiplookup(hostx)

        # Cloudflare Detection - IP range check first, HTTP header check as backup
        if is_cloudflare_ip(hostx.address):
            hostx.cloudflare = True
        elif is_cloudflare_headers(hostx):
            hostx.cloudflare = True

        if hostx.cloudflare:
            print("[+] Cloudflare: Target appears to be behind Cloudflare")

        if ipv6_enabled==True & hostx.ipv6==True:
            sslGrabber6(hostx,443)

        # Fetch SSL Certificates [Default: 21, 25, 443, 993, 8443]
        for port in ports:
            sslGrabber(hostx, port)

        # Check 80/tcp over HTTP
        analyze_header("Location", hostx)

        # Querying HackerTarget.com API
        queryAPI("https://api.hackertarget.com/reverseiplookup/?q=", hostx)

        if hostx.hname:
            if args.verify:
                counter = verify(hostx)
            else:
                print("[+] Hostnames: ")
                for item in hostx.hname:
                    print(item)
                    counter += 1

        else:
            print("[-] Hostnames: no results")
            continue

        if (hostx.apps):
            print("[+] Web Apps:")
            for url in hostx.apps:
                print(url)

        data_dict["hostx.address"] = hostx
        # END FOR LOOP
    # END IF

    write_results()
    return counter
# End of Main Function


# Main Module
if __name__ == "__main__":
    signal.signal(signal.SIGINT, sig_handler)  # Signal Listener
    start_time = time()  # Start Counter
    initialise()  # Input Argument Checks
    display_banner()  # Banner
    load_cloudflare_ranges()  # Load Cloudflare IP ranges for detection
    targets = read_targets()
    counter = main(sys.argv,targets)  # Main Function
    stats(start_time,counter,targets)
# EOF