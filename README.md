# CodeScope

### A visual code exploration tool for Python projects.

**CodeScope** is a desktop application designed to help developers explore and understand Python codebases through visual representations of their structure and AI-powered explanations.

## Features

- Python source-code exploration.
- Visual representation of project structure.
- Graph-based code visualization.
- AI-powered code explanations.
- Exploration of functions, classes and imports.

## How It Works

CodeScope analyzes Python source files and extracts structural information about the project.

It identifies elements such as files, functions, classes, imports, conditions and loops. This information is then used to create a visual representation of the codebase, making it easier to explore how different parts of a project relate to one another.

The AI Explainer provides additional explanations of selected code elements through a supported AI provider.

## Technologies Used

- Python
- Tkinter
- NetworkX
- Matplotlib
- PyInstaller
- Google Gemini API

## Installation

### Requirements

- Python 3.10 or newer.
- Git.
- Required Python packages.

### Clone the repository

```bash
git clone https://github.com/mohamedsamman991/CodeScope.git
cd CodeScope
```

### Create a virtual environment

**Windows:**

```powershell
python -m venv .venv
.venv\Scripts\activate
```

**Linux:**

```bash
python -m venv .venv
source .venv/bin/activate
```

### Install dependencies

```bash
python -m pip install matplotlib networkx
```

### Run CodeScope

```bash
python codescope.py
```

## AI Configuration

CodeScope's AI Explainer requires a supported AI provider and a valid API key.

Configure the provider and credentials through the application's AI Settings.

Core code exploration and graph visualization are intended to work independently of AI.

## Current Limitations

- Python is currently the supported programming language.
- AI explanations depend on an available provider and valid API credentials.

## Future Improvements

- Support for additional programming languages.
- Additional AI provider integrations.
- Further improvements to code exploration and visualization.

## License

See the repository for license information.
