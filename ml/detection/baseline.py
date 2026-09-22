
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# Sample network traffic features
X = np.array([
    [10, 100, 20],
    [12, 110, 22],
    [15, 120, 25],
    [1000, 5000, 2000],
    [1200, 6000, 2500],
    [1100, 5500, 2300],
    [20, 150, 30],
    [18, 140, 28],
    [1300, 6500, 2800],
    [1400, 7000, 3000]
])

# 0 = Normal, 1 = Attack
y = np.array([0, 0, 0, 1, 1, 1, 0, 0, 1, 1])

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

predictions = model.predict(X_test)
accuracy = accuracy_score(y_test, predictions)

print("Predictions:", predictions)
print("Accuracy:", accuracy)