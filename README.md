# 🛡️ PhishGuard – Phishing URL Detector

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:FF416C,100:FF4B2B&height=200&section=header&text=🛡️%20PhishGuard&fontSize=45&fontColor=ffffff&animation=fadeIn&fontAlignY=35&desc=Rule-Based%20Phishing%20URL%20Detection&descSize=18&descAlignY=55" width="100%"/>

<a href="https://git.io/typing-svg">
<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&pause=1000&color=FF416C&center=true&vCenter=true&width=600&height=50&lines=Detect+Suspicious+URLs;131+Heuristic+Rules+Across+11+Stages;Browse+Smarter.+Stay+Safer." alt="Typing SVG"/>
</a>

<br/>

![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=for-the-badge&logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=for-the-badge&logo=css3&logoColor=white)
![Chrome Extension](https://img.shields.io/badge/Chrome-Manifest%20V3-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)

</div>

---

## 🎯 About the Project

**PhishGuard** is a rule-based Chrome browser extension that detects potentially dangerous phishing URLs.

It analyzes website URLs using **131 heuristic rules across 11 detection stages** to identify suspicious patterns, lookalike domains, unusual characters and other potential phishing indicators.

The extension provides real-time analysis, risk classifications and warning screens to help users browse more safely.

## ✨ Features

- Real-time URL monitoring.
- 131 heuristic detection rules.
- Lookalike domain and brand impersonation detection.
- Manual URL scanner.
- Risk scoring and classification.
- Detailed detection reasons.
- Browser toolbar status indicators.
- Warning screens for potentially risky websites.

### Detection Results

| Status | Description |
|---|---|
| 🟢 SAFE | No significant warning signs detected. |
| 🟡 SUSPICIOUS | Potentially suspicious URL characteristics found. |
| 🔴 PHISHING | Strong phishing indicators detected. |
| ⚪ UNVERIFIED | Unable to confidently classify the URL. |

---

## 📸 Screenshots

### Main Extension Interface

![PhishGuard Main Interface](screenshots/main-popup.png)

### Website Detection Results

| SAFE | SUSPICIOUS |
|---|---|
| ![Safe Detection](screenshots/safe-detection.png) | ![Suspicious Detection](screenshots/suspicious-detection.png) |

| PHISHING | Manual Scanner |
|---|---|
| ![Phishing Detection](screenshots/phishing-detection.png) | ![Manual Scanner](screenshots/manual-scanner.png) |

### Detection Reasons and Warning Screen

| Detection Reasons | Warning Screen |
|---|---|
| ![Detection Reasons](screenshots/detection-reasons.png) | ![Warning Screen](screenshots/warning-screen.png) |

---

## 🛠️ Technologies Used

- **JavaScript** – Detection logic and extension functionality.
- **HTML5** – Interface structure.
- **CSS3** – Styling and design.
- **Chrome Extensions API (Manifest V3)** – Browser integration.
- **Node.js** – Automated testing.
- **Git & GitHub** – Version control.

---

## 🚀 Installation and Usage

Follow these steps to run PhishGuard in your own Chrome browser.

### 1. Clone the Repository

```bash
git clone https://github.com/usmansami1/Phishing-URL-BrowserExtension.git
```

### 2. Open Chrome Extensions

Enter the following address in your Chrome browser:

```text
chrome://extensions/
```

### 3. Enable Developer Mode

Turn on **Developer mode** using the toggle in the top-right corner.

### 4. Load PhishGuard

1. Click **Load unpacked**.
2. Select the cloned PhishGuard project folder containing `manifest.json`.
3. Click **Select Folder**.

### 5. Start Browsing

- Pin the PhishGuard extension to your toolbar.
- Visit a website to see its automatic URL analysis.
- Click the extension icon to view the detection result.
- Use the manual scanner to analyze URLs without visiting them.
- Review warning screens when potentially dangerous URLs are detected.

**Note:** If you modify the extension's source code, reload it from `chrome://extensions/` to apply the changes.

---

<div align="center">

## 🛡️ Browse Smarter. Stay Safer.

**PhishGuard – Helping users identify phishing threats, one URL at a time.**

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:FF416C,100:FF4B2B&height=100&section=footer" width="100%"/>

</div>