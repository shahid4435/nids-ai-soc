
import pandas as pd
from pathlib import Path

folder = Path("ml/data/raw/MachineLearningCVE")
output = Path("ml/data/processed")
output.mkdir(parents=True, exist_ok=True)

files = list(folder.glob("*.csv"))
data = []

for file in files:
    print("Loading:", file.name)

    df = pd.read_csv(file)
    df.columns = df.columns.str.strip()

    df["Label"] = df["Label"].str.strip()
    df["Label"] = df["Label"].apply(
        lambda x: 0 if x == "BENIGN" else 1
    )

    data.append(df)

df = pd.concat(data, ignore_index=True)

df = df.replace([float("inf"), float("-inf")], pd.NA)
df = df.dropna()
df = df.drop_duplicates()

benign = df[df["Label"] == 0].sample(
    n=min(100000, len(df[df["Label"] == 0])),
    random_state=42
)

attack = df[df["Label"] == 1].sample(
    n=min(100000, len(df[df["Label"] == 1])),
    random_state=42
)

final_df = pd.concat([benign, attack])
final_df = final_df.sample(frac=1, random_state=42)

final_df.to_csv(output / "network_traffic.csv", index=False)

print("\nDataset prepared successfully!")
print("Shape:", final_df.shape)
print("\nLabels:")
print(final_df["Label"].value_counts())