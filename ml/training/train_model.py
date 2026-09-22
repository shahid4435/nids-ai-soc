import joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
from pathlib import Path

# Load dataset
file = Path("ml/data/processed/network_traffic.csv")
df = pd.read_csv(file)

# Separate features and labels
X = df.drop("Label", axis=1)
y = df["Label"]

# Convert features to numeric
X = X.apply(pd.to_numeric, errors="coerce")
X = X.fillna(0)

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))

# Train model
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

# Predictions
y_pred = model.predict(X_test)

# Evaluation
print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# Save model
joblib.dump(model, "ml/training/random_forest_model.pkl")

print("\nModel saved successfully!")