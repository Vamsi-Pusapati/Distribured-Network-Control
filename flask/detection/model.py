import os
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
import pandas as pd

# NEW → bring in TensorFlow explicitly
import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, ReLU, Softmax
from tensorflow.keras.callbacks import EarlyStopping

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score


# Step 1: Load the dataset
file_path = 'sample.csv'
data = pd.read_csv(file_path)

# Step 2: Clean column names
data.columns = data.columns.str.strip()

# Step 3: Filter for specific labels: only NORMAL and MITM_DOS
data = data[data['Label'].isin(['NORMAL', 'MITM_DOS'])]

# Step 4: Drop NA values
data = data.dropna()

# Step 5: Select only the desired columns (11 columns: 10 features + Label)
selected_columns = [
    'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Protocol',
    'Tot Fwd Pkts', 'Tot Bwd Pkts', 'TotLen Fwd Pkts', 'TotLen Bwd Pkts',
    'Fwd Pkt Len Mean', 'Bwd Pkt Len Mean', 'Label'
]
data = data[selected_columns]

# Step 6: Remove non-digit characters where applicable (for non-Label columns)
for column in data.columns:
    if data[column].dtype == 'object' and column != 'Label':
        try:
            data[column] = data[column].apply(
                lambda x: int(''.join(filter(str.isdigit, str(x)))) 
                if isinstance(x, str) and any(char.isdigit() for char in x) 
                else x
            )
        except Exception as e:
            print(f"Error processing column {column}: {e}")

# Step 7: Encode string-type columns (excluding Label)
for column in data.columns:
    if data[column].dtype == 'object' and column != 'Label':
        encoder = LabelEncoder()
        data[column] = encoder.fit_transform(data[column].astype(str))

# Step 8: Encode the target variable (Label)
label_encoder = LabelEncoder()
data['Label'] = label_encoder.fit_transform(data['Label'])  # NORMAL=0, MITM_DOS=1
print("Label classes:", label_encoder.classes_)  # Should show ['MITM_DOS', 'NORMAL'] or vice versa

# Step 9: Prepare features and target
X = data.drop('Label', axis=1)  # This gives you 10 feature columns
y = data['Label']

# Step 10: Scale the features
scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
joblib.dump(scaler, 'scaler.pkl')  # Save scaler for inference if needed

# Print the order of feature columns (the order the model expects)
feature_order = X.columns.tolist()
print("Feature Order:")
print(feature_order)

# Step 11: Train-test split
X_train, X_test, y_train, y_test = train_test_split(X_scaled, y, test_size=0.2, random_state=35)

# Step 12: Build the model
model = Sequential()
input_dim = X_train.shape[1]  # Should be 10
model.add(Dense(units=90, input_dim=input_dim))
model.add(ReLU())

# Add 9 hidden layers with 90 units each
for _ in range(9):
    model.add(Dense(units=90))
    model.add(ReLU())

# Output layer for binary classification (2 classes)
output_dim = len(label_encoder.classes_)  # 2 classes: dos attack and normal
model.add(Dense(units=output_dim))
model.add(Softmax())

# Step 13: Compile the model
model.compile(optimizer='adam', loss='sparse_categorical_crossentropy', metrics=['accuracy'])

# Step 14: Train the model
early_stopping = EarlyStopping(monitor='val_loss', patience=5, restore_best_weights=True)
model.fit(X_train, y_train, epochs=50, batch_size=32, validation_split=0.2, callbacks=[early_stopping])

# Step 15: Evaluate the model on test data
test_loss, test_accuracy = model.evaluate(X_test, y_test)
print(f"Test Loss: {test_loss}, Test Accuracy: {test_accuracy}")


# ----- Markdown Cell [11] -----
# ## 5  Save artefacts for inference

# ----- Cell [12] -----
# Step 16: Save artefacts for inference
# --- after training / evaluation ---
ARTIFACT_DIR = "model_output"
os.makedirs(ARTIFACT_DIR, exist_ok=True)

# ✅ Keras v3 format (single .keras file)
model.save(os.path.join(ARTIFACT_DIR, "dos_detector.keras"), save_format="keras")

# Save preprocessing artefacts
joblib.dump(scaler,        os.path.join(ARTIFACT_DIR, "scaler.pkl"))
joblib.dump(label_encoder, os.path.join(ARTIFACT_DIR, "label_encoder.pkl"))
print("Saved to", ARTIFACT_DIR)
