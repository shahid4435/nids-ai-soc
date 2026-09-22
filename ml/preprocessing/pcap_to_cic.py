from cicflowmeter.sniffer import create_sniffer

pcap_file = "data/pcap/bruteforce.pcap"
output_file = "ml/data/processed/cic_flows.csv"

sniffer, session = create_sniffer(
    pcap_file,
    None,
    "csv",
    output_file
)

print("Processing PCAP...")
sniffer.start()
sniffer.join()

session.flush_flows()

print("CSV created successfully!")
