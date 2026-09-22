
import pandas as pd
import joblib

# Load model and dataset
model = joblib.load("ml/training/random_forest_model.pkl")
df = pd.read_csv("ml/data/processed/network_traffic.csv")

# Select features
X = df.drop("Label", axis=1)
X = X.apply(pd.to_numeric, errors="coerce").fillna(0)

# Predict first 5 traffic records
predictions = model.predict(X.head(5))

for prediction in predictions:
    if prediction == 0:
        print("Prediction: BENIGN")
    else:
        print("Prediction: ATTACK")