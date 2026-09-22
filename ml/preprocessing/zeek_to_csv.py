
import pandas as pd
from pathlib import Path

# File paths
input_file = Path("data/pcap/zeek_output/conn.log")
output_file = Path("ml/data/processed/zeek_connections.csv")

# Read Zeek log
with open(input_file, "r") as file:
    lines = file.readlines()

# Extract column names
for line in lines:
    if line.startswith("#fields"):
        columns = line.strip().split("\t")[1:]
        break

# Extract data rows
data = []

for line in lines:
    if not line.startswith("#") and line.strip():
        data.append(line.strip().split("\t"))

# Create DataFrame
df = pd.DataFrame(data, columns=columns)

# Save as CSV
output_file.parent.mkdir(parents=True, exist_ok=True)
df.to_csv(output_file, index=False)

print("Zeek log converted successfully!")
print("Shape:", df.shape)
print("Saved to:", output_file)