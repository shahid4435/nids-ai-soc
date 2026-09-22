import pandas as pd

path = "ml/data/raw/MachineLearningCVE/"

files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"
]

for file in files:
    print("\nFile:", file)

    df = pd.read_csv(path + file, encoding="latin1")
    df.columns = df.columns.str.strip()
    df["Label"] = df["Label"].str.strip()

    print(df["Label"].value_counts())
