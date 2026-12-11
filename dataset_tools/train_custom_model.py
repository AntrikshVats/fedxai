# ============================================================
# FEDERATED XGBOOST IDS - CUSTOM DATASET TRAINER
# ============================================================

import pandas as pd
import numpy as np
import json
import os
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import xgboost as xgb
import shap

def train_custom_model(dataset_path="dataset.csv", output_path="custom_model.json"):
    print("==================================================")
    print("  TrustMesh Model Training (Custom Local Data)    ")
    print("==================================================")
    
    if not os.path.exists(dataset_path):
        print(f"Error: Dataset file '{dataset_path}' not found.")
        return
        
    print(f"Loading dataset from {dataset_path}...")
    df = pd.read_csv(dataset_path)
    
    print(f"Dataset shape: {df.shape}")
    print("Class distribution:")
    print(df['Label'].value_counts())
    print("-" * 50)
    
    # Extract features and labels
    X = df.drop('Label', axis=1)
    y = df['Label']
    
    # Encode labels
    print("Encoding labels...")
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)
    
    # Save the label mapping
    label_mapping = {int(index): label for index, label in enumerate(le.classes_)}
    print(f"Label Mapping: {label_mapping}")
    
    # Split the dataset
    print("Splitting dataset into train/test sets...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded if len(set(y_encoded)) > 1 else None
    )
    
    # Initialize XGBoost Classifier (Using CPU 'hist' to avoid forcing CUDA if not available)
    print("\nInitializing XGBoost Classifier...")
    model = xgb.XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        objective='multi:softprob' if len(le.classes_) > 2 else 'binary:logistic',
        num_class=len(le.classes_) if len(le.classes_) > 2 else None,
        eval_metric='mlogloss' if len(le.classes_) > 2 else 'logloss',
        use_label_encoder=False,
        tree_method='hist', 
        random_state=42
    )
    
    # Train the model
    print("Training model...")
    model.fit(X_train, y_train)
    
    # Evaluate the model
    print("\nEvaluating model on test set...")
    y_pred = model.predict(X_test)
    
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Accuracy: {accuracy:.4f}")
    
    print("\nClassification Report:")
    unique_classes_in_test = np.unique(y_test)
    target_names = [le.classes_[i] for i in unique_classes_in_test]
    print(classification_report(y_test, y_pred, target_names=target_names))
    
    # Feature Importance
    print("\nExtracting Top 10 Feature Importances...")
    importance_df = pd.DataFrame({
        "Feature": X.columns,
        "Importance": model.feature_importances_
    }).sort_values(by="Importance", ascending=False)
    print(importance_df.head(10))
    
    # Save the model
    print("-" * 50)
    print(f"Saving model to {output_path}...")
    model.save_model(output_path)
    
    # Save label encoder classes so backend knows how to decode predictions
    le_path = output_path.replace(".json", "_labels.json")
    with open(le_path, 'w') as f:
        json.dump(label_mapping, f)
        
    print(f"Saved label mapping to {le_path}")
    print("\nTraining complete! You can now use this custom model in the backend.")

if __name__ == "__main__":
    train_custom_model()
