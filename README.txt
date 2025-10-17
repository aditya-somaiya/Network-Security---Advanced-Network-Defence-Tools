Part 1 - mysniffer.py

Command: python mysniffer.py

Output description: It will extract required fields from required packets and display it.


Code description: 

parse_args():

Purpose: Parses command-line arguments using the argparse module.
Arguments:
None
Returns:
An argparse.Namespace object containing parsed arguments.

parse_http(packet):

Purpose: Parses HTTP packets to extract method, URI, and host information.
Arguments:
packet: The packet to be parsed.
Returns:
A tuple containing method, URI, and host extracted from the HTTP packet.

is_tls_client_hello(tcp_payload):

Purpose: Determines whether a TCP payload represents a TLS Client Hello message.
Arguments:
tcp_payload: The TCP payload to be checked.
Returns:
True if the payload represents a TLS Client Hello message, otherwise False.

parse_tls_client_hello(tcp_payload):

Purpose: Parses TLS Client Hello messages to extract TLS version and server name.
Arguments:
tcp_payload: The TCP payload containing TLS Client Hello message.
Returns:
A tuple containing TLS version and server name extracted from the TLS Client Hello message.

process_packet(packet):

Purpose: Processes packets, identifying TLS packets and extracting relevant information.
Arguments:
packet: The packet to be processed.
Returns:
A tuple containing TLS version and server name extracted from TLS packets.

tls_version_to_string(version):

Purpose: Converts TLS version numbers to human-readable strings.
Arguments:
version: The TLS version number to be converted.
Returns:
A human-readable string representing the TLS version.

analyze_packet(packet):

Purpose: Analyzes packets, printing relevant information about HTTP and TLS packets.
Arguments:
packet: The packet to be analyzed.
Returns:
None (prints analysis results to stdout).

main():

Purpose: Orchestrates the execution flow of the script.
Arguments:
None
Returns:
None (executes the packet sniffing process).

Test cases:

1. http://mpaxos.com/

Output: 03-09-24 18:59:35     HTTP  Source -> 10.0.2.15:49314    Destination -> 130.245.173.12:80 Host -> mpaxos.com Method -> GET URI -> /

2. http://portquiz.net:3222   . This tests the code for non standard ports HTTP traffic
Output: 03-09-24 19:00:32     HTTP  Source -> 10.0.2.15:43978    Destination -> 35.180.139.74:3222 Host -> portquiz.net:3222 Method -> GET URI -> /

3. http://example.com/asdfg
Output: 03-09-24 19:02:35     HTTP  Source -> 10.0.2.15:51420    Destination -> 93.184.216.34:80 Host -> example.com Method -> GET URI -> /asdfg



4. Now we test for TLS Client Hello traffic. We will try to generate diverse traffic and print to see if version numbers change, server names are printed and it is able to detect traffic for non standard ports:

Output:

03-09-24 19:05:48     TLS 1.2  Source -> 10.0.2.15:51226    Destination -> 34.149.100.209:443    Servername -> firefox.settings.services.mozilla.com
03-09-24 19:05:56     TLS 1.2  Source -> 10.0.2.15:49704    Destination -> 18.134.37.119:4234    Servername -> portquiz.takao-tech.com
03-09-24 19:05:56     TLS 1.2  Source -> 10.0.2.15:49698    Destination -> 18.134.37.119:4234    Servername -> portquiz.takao-tech.com
03-09-24 19:05:57     TLS 1.2  Source -> 10.0.2.15:37384    Destination -> 172.67.74.152:443    Servername -> api.ipify.org
03-09-24 19:06:09     TLS 1.2  Source -> 10.0.2.15:47476    Destination -> 18.134.37.119:2344    Servername -> portquiz.takao-tech.com
03-09-24 19:06:09     TLS 1.2  Source -> 10.0.2.15:47490    Destination -> 18.134.37.119:2344    Servername -> portquiz.takao-tech.com
03-09-24 19:06:26     TLS 1.2  Source -> 10.0.2.15:40308    Destination -> 34.117.237.239:443    Servername -> contile.services.mozilla.com
03-09-24 19:06:30     TLS 1.2  Source -> 10.0.2.15:51120    Destination -> 34.160.144.191:443    Servername -> content-signature-2.cdn.mozilla.net
03-09-24 19:06:31     TLS 1.2  Source -> 10.0.2.15:58686    Destination -> 34.107.243.93:443    Servername -> push.services.mozilla.com
03-09-24 19:06:47     TLS 1.2  Source -> 10.0.2.15:51334    Destination -> 172.253.63.94:443    Servername -> www.gstatic.com
03-09-24 19:06:47     TLS 1.2  Source -> 10.0.2.15:38270    Destination -> 172.253.63.155:443    Servername -> googleads.g.doubleclick.net
03-09-24 19:06:48     TLS 1.2  Source -> 10.0.2.15:38050    Destination -> 142.251.16.157:443    Servername -> www.googleadservices.com
03-09-24 19:06:48     TLS 1.2  Source -> 10.0.2.15:51350    Destination -> 172.253.63.94:443    Servername -> www.gstatic.com
03-09-24 19:06:48     TLS 1.2  Source -> 10.0.2.15:34812    Destination -> 142.251.179.94:443    Servername -> fonts.gstatic.com
03-09-24 19:06:48     TLS 1.2  Source -> 10.0.2.15:46022    Destination -> 142.251.167.139:443    Servername -> ogs.google.com
03-09-24 19:07:04     TLS 1.0  Source -> 10.0.2.15:34878    Destination -> 142.251.16.104:443    Servername -> www.google.com
03-09-24 19:07:10     TLS 1.1  Source -> 10.0.2.15:34884    Destination -> 142.251.16.104:443    Servername -> www.google.com
03-09-24 19:07:19     TLS 1.2  Source -> 10.0.2.15:54082    Destination -> 172.253.122.101:443    Servername -> play.google.com
03-09-24 19:07:19     TLS 1.2  Source -> 10.0.2.15:54096    Destination -> 172.253.122.101:443    Servername -> play.google.com


Looking at the destination port, it is able to detect non standard ports.
We are able to test some traffic which has TLS versions 1.0 and 1.1

5. Reading from trace file

python mysniffer.py -r hw1.pcap                                                                                                                                                                                                        
reading from file hw1.pcap, link-type EN10MB (Ethernet), snapshot length 65535
01-12-13 22:30:48     HTTP  Source -> 92.240.68.152:9485    Destination -> 192.168.0.200:80 Host -> Unknown Method -> GET URI -> http://pic.leech.it/i/f166c/479246b0asttas.jpg
01-12-13 22:30:49     HTTP  Source -> 192.168.0.200:40341    Destination -> 87.98.246.8:80 Host -> pic.leech.it:80 Method -> GET URI -> /i/f166c/479246b0asttas.jpg
01-12-13 22:31:19     HTTP  Source -> 92.240.68.152:17260    Destination -> 192.168.0.200:80 Host -> Unknown Method -> GET URI -> http://ecx.images-amazon.com/images/I/41oZ1XsiOAL._SL500_AA300_.jpg
01-12-13 22:31:19     HTTP  Source -> 192.168.0.200:40630    Destination -> 216.137.63.121:80 Host -> ecx.images-amazon.com:80 Method -> GET URI -> /images/I/41oZ1XsiOAL.
01-12-13 22:31:50     HTTP  Source -> 92.240.68.152:19957    Destination -> 192.168.0.200:80 Host -> Unknown Method -> GET URI -> http://images4.byinter.net/DSC442566.gif
01-12-13 22:31:50     HTTP  Source -> 192.168.0.200:55528    Destination -> 159.148.96.184:80 Host -> images4.byinter.net:80 Method -> GET URI -> /DSC442566.gif


Users also have the ability to specify interface.

Example: python mysniffer.py -i eth0




Part 2 - arpwatch.py

How to run? 
Command: python arpwatch.py

Output description:
    It will print the arp table that was created by reading the information from host system.
    Then it will start monitoring ARP traffic.
    When it finds an IP address which is present in the initial table, it will check the ARP response to see the MAC address.
    If there is a difference, WARNING message will be printed.

The code for arpwatch.py has two main functions:

read_arp_cache():
    This function reads the ARP cache of the local system by executing the command arp -n using os.popen().
    It parses the output to extract IP-MAC address mappings and stores them in a dictionary.
    It then returns this ARP cache dictionary.

arp_monitor():
    This function starts by calling read_arp_cache() to get the initial ARP cache.
    It prints this initial cache.
    Then, it defines an internal function arp_monitor_callback(pkt) to be called whenever an ARP packet is sniffed by scapy.
    The callback function checks if the packet is an ARP packet and if it's an ARP request or response (operations 1 and 2).
    If it is, it compares the source MAC address in the packet with the MAC address stored in the ARP cache for the corresponding IP.
    If they don't match, it prints a warning message indicating possible ARP spoofing.

Output test cases:

Starting the file:


Output:
                                                                                                                                                                                                                   
Initial ARP cache: {'10.0.2.2': '52:54:00:12:35:02'}
Starting ARP monitor...



Then I start the script to spoof ARP in a separate terminal.
That looks like this:

Run: python spoofARP.py (my spoofing script)
ARP packets sent to spoof 10.0.2.3 and 10.0.2.2.
ARP packets sent to spoof 10.0.2.3 and 10.0.2.2.
ARP packets sent to spoof 10.0.2.3 and 10.0.2.2.
ARP packets sent to spoof 10.0.2.3 and 10.0.2.2.
ARP packets sent to spoof 10.0.2.3 and 10.0.2.2.


It will send these ARP packets periodically.


Output of detector:

WARNING: ARP spoofing detected for 10.0.2.2! Original MAC: 52:54:00:12:35:02, New MAC: 08:00:27:14:8a:6e
WARNING: ARP spoofing detected for 10.0.2.2! Original MAC: 52:54:00:12:35:02, New MAC: 08:00:27:14:8a:6e
WARNING: ARP spoofing detected for 10.0.2.2! Original MAC: 52:54:00:12:35:02, New MAC: 08:00:27:14:8a:6e
WARNING: ARP spoofing detected for 10.0.2.2! Original MAC: 52:54:00:12:35:02, New MAC: 08:00:27:14:8a:6e
WARNING: ARP spoofing detected for 10.0.2.2! Original MAC: 52:54:00:12:35:02, New MAC: 08:00:27:14:8a:6e


Which is accurate as in the spoofing script, we aim to change the MAC address of this IP address to our own IP address.


Users also have the option to specify interface.
Example: python arpwatch.py -i eth0