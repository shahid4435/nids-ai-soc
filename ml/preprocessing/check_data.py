
import pandas as pd
from pathlib import Path

files = list(Path("ml/data/raw/MachineLearningCVE").glob("*.csv"))

df = pd.read_csv(files[0])

print("File:", files[0].name)
print("Shape:", df.shape)
print("\nColumns:")
print(df.columns.tolist())
print("\nLabels:")
print(df[" Label"].value_counts())