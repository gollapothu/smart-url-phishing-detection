# Smart URL Phishing Detection System

## Project Overview
An AI-powered web application that analyzes URLs and identifies potential phishing threats using machine learning and rule-based analysis.

## Key Features
- URL phishing detection
- Random Forest machine learning model
- 20 URL-based features
- Python FastAPI service
- Spring Boot backend
- MySQL scan history
- React frontend
- Risk score and threat indicators
- Model performance dashboard
- Feature importance analysis

## Technologies Used
- Frontend: React, JavaScript, Vite
- Backend: Java, Spring Boot
- Machine Learning: Python, Scikit-learn
- API: FastAPI
- Database: MySQL
- Model: Random Forest
- Build Tool: Maven

## Project Architecture
1. React frontend accepts a URL.
2. Spring Boot backend processes the request.
3. Python FastAPI performs ML prediction.
4. Rule-based analysis evaluates URL indicators.
5. Results are displayed on the frontend.
6. Scan history is stored in MySQL.

## Project Structure
- ml-service/
- phishing-detection/
- phishing-frontend/
- project-screenshots/
- project-report/

## Model Evaluation
- Total dataset: 40 URLs
- Training data: 30 URLs
- Testing data: 10 URLs
- Current test accuracy: 100%

Note: Results are based on a small test dataset and do not guarantee real-world performance.

## Screenshots
See the project-screenshots folder.

## Security
- Database credentials use environment variables.
- Never upload passwords or secret keys.
- Predictions are security indicators, not guarantees.

## Academic Project
Department: Computer Science and Engineering

Academic Year: 2026-2027

## Application Screenshots

### Home Page
![Home Page](project-screenshots/Home_Page.png)

### Legitimate URL Detection
![Legitimate URL](project-screenshots/Legitimate_URL.png)

### Phishing Detection
![Phishing Detection](project-screenshots/Phishing_Detection.png)

### Model Performance Dashboard
![Model Dashboard](project-screenshots/Model_Dashboard.png)




