import pandas as pd
import joblib
import os
import sys
sys.path.append(os.getcwd())
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, confusion_matrix
from backend.text_preprocessing import preprocess
from backend.url_features import extract_url_features

os.makedirs("models", exist_ok=True)

print("Training Message Detection Model...")
df_msg = pd.read_csv("dataset/sms_dataset.csv")
X_text = df_msg["message"].apply(preprocess)
y_text = df_msg["label"]

X_train, X_test, y_train, y_test = train_test_split(X_text, y_text, test_size=0.25, random_state=42)

vectorizer = TfidfVectorizer(max_features=1000)
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

text_clf = RandomForestClassifier(n_estimators=100, random_state=42)
text_clf.fit(X_train_vec, y_train)

joblib.dump(vectorizer, "models/tfidf_vectorizer.pkl")
joblib.dump(text_clf, "models/random_forest_text.pkl")
print("Message Model Evaluation:")
print(classification_report(y_test, text_clf.predict(X_test_vec)))

print("\nTraining URL Detection Model...")
df_url = pd.read_csv("dataset/url_dataset.csv")
features = df_url["url"].apply(extract_url_features)
feature_cols = ["url_length", "domain_length", "https", "ip_address", "subdomain_count", "special_character_count", "suspicious_keyword_count"]
X_url = pd.DataFrame([[f[col] for col in feature_cols] for f in features], columns=feature_cols)
y_url = df_url["label"]

X_train_u, X_test_u, y_train_u, y_test_u = train_test_split(X_url, y_url, test_size=0.25, random_state=42)

url_clf = RandomForestClassifier(n_estimators=100, random_state=42)
url_clf.fit(X_train_u, y_train_u)

joblib.dump(url_clf, "models/random_forest_url.pkl")
print("URL Model Evaluation:")
print(classification_report(y_test_u, url_clf.predict(X_test_u)))
print("Confusion Matrix (URL):\n", confusion_matrix(y_test_u, url_clf.predict(X_test_u)))