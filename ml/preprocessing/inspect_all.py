
import pandas as pd
from pathlib import Path

folder = Path("ml/data/raw/MachineLearningCVE")

for file in folder.glob("*.csv"):
    df = pd.read_csv(file)

    print("\nFile:", file.name)
    print("Rows:", len(df))
    print(df[" Label"].value_counts().to_string())