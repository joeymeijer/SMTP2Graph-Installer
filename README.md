# SMTP2Graph Installer

This repository contains the interactive Windows installer for [SMTP2Graph](https://smtp2graph.com).

Use the interactive menu to:

- Create an Entra ID App Registration with the `Mail.Send` application permission, admin consent, and a client secret.
- Download and install the latest version of SMTP2Graph.
- Create or update the configuration file at `C:\ProgramData\SMTP2Graph\config.yml`.

## Getting started

Open **PowerShell as Administrator** and run:

```powershell
irm https://raw.githubusercontent.com/joeymeijer/SMTP2Graph-Installer/main/Install-SMTP2Graph.ps1 | iex
```

This downloads the script from the `main` branch and runs it immediately. Select the steps you want to perform in the interactive menu.

Requires PowerShell 5.1 or later. Creating the App Registration and granting admin consent also require sufficient permissions in the Entra ID tenant. The installer offers to install the `Microsoft.Graph.Authentication` module if it is missing.
