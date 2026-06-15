# 🔐 Advanced Random Password Generator

A feature-rich desktop application to generate secure, customizable passwords — built with Python and Tkinter. Covers 7 core learning objectives including randomization, input validation, security rules, and clipboard integration.

---

## 📸 Features

- **Secure Password Generation** — Uses Python's `secrets` module for cryptographically strong passwords
- **Custom Character Sets** — Toggle uppercase, lowercase, digits, and symbols independently
- **Presets** — One-click presets: PIN, Letters only, Alphanumeric, Full, Symbols heavy
- **Length Control** — Slider + manual input (4 to 256 characters)
- **Strength Meter** — Real-time score with detailed checklist (length, diversity, character types)
- **No-Repeat Mode** — Ensures every character in the password is unique
- **Exclude Ambiguous Characters** — Removes confusing characters like `O`, `0`, `I`, `l`
- **Custom Exclude** — Manually block specific characters from the pool
- **Batch Generation** — Generate up to 100 passwords at once
- **Clipboard Copy** — Copy single or all batch passwords instantly
- **Cross-platform** — Works on Windows, macOS, and Linux

---

## 🎯 Learning Objectives Covered

| # | Objective               | Implementation                              |
|---|-------------------------|---------------------------------------------|
| 1 | Randomization           | `random` and `secrets` modules              |
| 2 | Input Validation        | Regex-based validation via `re` module      |
| 3 | Character Set Handling  | `string` constants + custom pool builder    |
| 4 | GUI Design              | Tkinter with dark theme UI                  |
| 5 | Security Rules          | `secrets.choice()`, enforce-type guarantees |
| 6 | Clipboard Integration   | `pyperclip` with tkinter fallback           |
| 7 | Customization           | Presets, exclusions, batch mode             |

---

## 🛠️ Tech Stack

- **Language:** Python 3.8+
- **GUI:** Tkinter (built-in)
- **Clipboard:** pyperclip (optional)
- **Security:** `secrets` module (cryptographically secure)

---

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- Tkinter (comes pre-installed with Python on Windows and macOS)

> **Linux users:** If Tkinter is not available, install it with:
> ```bash
> sudo apt-get install python3-tk
> ```

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-username/password-generator.git
   cd password-generator
   ```

2. **Install optional dependency** *(recommended for clipboard support)*
   ```bash
   pip install pyperclip
   ```

3. **Run the application**
   ```bash
   python pass.py
   ```

---

## 📁 Project Structure

```
password-generator/
│
├── pass.py            # Main application file
├── requirements.txt   # Dependencies
└── README.md          # Project documentation
```

---

## 📋 How to Use

1. **Set Length** — Use the slider or type a number (4–256)
2. **Choose a Preset** — Or manually toggle character type checkboxes
3. **Configure Options** — Enable no-repeat, exclude ambiguous chars, or block custom chars
4. **Generate** — Click Generate (or change any setting for a live preview)
5. **Check Strength** — View the real-time strength score and checklist
6. **Copy** — Click Copy to grab the password to your clipboard
7. **Batch** — Set a quantity and generate multiple passwords at once

---

## 🔒 Security Notes

- When **Secure Mode** is enabled (default), passwords are generated using Python's `secrets` module, which is suitable for cryptographic use
- The **Enforce Types** option guarantees at least one character from each selected category appears in the password
- **No-Repeat Mode** ensures no character is used more than once

---

## 👤 Author

**Pramothraj**  
Feel free to fork, improve, and submit pull requests!

---

## 📄 License

This project is open source and available under the [MIT License](LICENSE).
