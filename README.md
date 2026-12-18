\# 🛡️ CyberShield



\### Deep Learning-Based Intrusion Detection and Data Leak Prevention System



CyberShield is an AI-powered cybersecurity monitoring platform designed to detect network intrusions, identify sensitive information exposure, and manage security incidents through a centralized dashboard.



It combines Machine Learning, Deep Learning, and Natural Language Processing to provide intelligent threat detection and data leak prevention.



\## 🚀 Key Features



\- \*\*Intrusion Detection System (IDS):\*\* Machine Learning and Deep Learning-based network attack detection.

\- \*\*Data Leak Prevention (DLP):\*\* Detect sensitive information in text and uploaded files.

\- \*\*NLP-Based Detection:\*\* Identify confidential content and sensitive entities.

\- \*\*Security Alerts:\*\* Centralized security alert generation and management.

\- \*\*Event Correlation:\*\* Identify relationships between security events.

\- \*\*Advanced Analytics:\*\* Attack patterns, risk assessment, and security trends.

\- \*\*Threat Intelligence:\*\* IP reputation lookup integration.

\- \*\*Authentication and RBAC:\*\* User authentication and role-based access control.

\- \*\*Security Audit Logging:\*\* Record important security-related activities.



\## 🧰 Technology Stack



| Component | Technologies |

|---|---|

| Backend | Python, FastAPI, SQLAlchemy |

| Frontend | React, Vite |

| Database | PostgreSQL |

| Machine Learning | Scikit-learn, Random Forest |

| Deep Learning | TensorFlow, Keras |

| NLP | spaCy |

| Visualization | Recharts |



\## 📁 Project Structure



```text

CyberShield/

├── backend/

├── frontend/

├── docs/

├── trained\_models/

├── .env.example

├── .gitignore

├── README.md

└── create\_dlp\_test\_files.py

```



\## ⚙️ Installation and Setup



\### 1. Clone the repository



```bash

git clone https://github.com/Hari-Krishna-Vemula/CyberShield.git

cd CyberShield

```



\### 2. Create a Python virtual environment



```bash

python -m venv venv

```



Activate it on Windows:



```powershell

.\\venv\\Scripts\\Activate.ps1

```



\### 3. Install backend dependencies



```bash

pip install -r backend/requirements.txt

```



\### 4. Configure environment variables



Copy `.env.example` to `.env`:



```powershell

Copy-Item .env.example .env

```



Update `.env` with your PostgreSQL connection string and a securely generated JWT secret.



Never commit your actual `.env` file.



\### 5. Start the backend



```bash
python -m backend
```

API documentation:

http://127.0.0.1:8001/docs

The project launcher starts the backend on port `8001`. If you start Uvicorn
directly instead, include `--port 8001`; Uvicorn otherwise defaults to port
`8000`.



\### 6. Install frontend dependencies



```powershell

cd frontend

npm install

```



\### 7. Start the frontend



```powershell

npm run dev

```



\## 🔐 Security Features



\- JWT-based authentication

\- Role-based access control

\- API rate limiting

\- Input validation

\- Security audit logging

\- DLP incident investigation

\- Security event correlation



\## 🎯 Project Objective



To develop an integrated cybersecurity monitoring solution that combines intelligent intrusion detection, data leak prevention, and centralized security analytics in a single platform.



\## 📌 Project Status



Under Development 🚧



Developed as a cybersecurity project using Machine Learning, Deep Learning, NLP, and modern web technologies.



\## 👨‍💻 Repository



GitHub: https://github.com/Hari-Krishna-Vemula/CyberShield

