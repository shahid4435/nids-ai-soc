import pandas as pd
import joblib

model = joblib.load("ml/training/random_forest_model.pkl")
zeek = pd.read_csv("ml/data/processed/zeek_connections.csv")

print("Model features:", len(model.feature_names_in_))
print("\nRequired features:")
print(model.feature_names_in_)

print("\nZeek features:", len(zeek.columns))
print(zeek.columns.tolist())