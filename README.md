# ⚙️ RevRust

> Un toolkit moderne de reverse engineering écrit en Rust.

RevRust est un outil en ligne de commande conçu pour faciliter l'analyse de fichiers binaires. Il fournit rapidement des informations sur les exécutables, les bibliothèques et les fichiers compilés grâce à une interface simple, performante et multiplateforme.

## ✨ Fonctionnalités

- 📄 Informations générales sur un fichier binaire
- 🔑 Calcul des empreintes MD5 et SHA-256
- 📦 Détection automatique du format (ELF, PE, Mach-O...)
- 📥 Affichage des imports
- 📤 Affichage des exports
- 🧩 Analyse des sections
- 📊 Calcul de l'entropie des sections
- 🔍 Extraction des chaînes de caractères
- 🧱 Hexdump d'un fichier ou d'une section
- ⚡ Désassemblage avec Capstone
- 🛡️ Analyse avec des règles YARA intégrées ou personnalisées
- 🧠 Détection du type de fichier via les Magic Bytes

## 🚀 Installation

Clonez le dépôt :

```bash
git clone https://github.com/votre-utilisateur/revrust.git
cd revrust
```

Compilez le projet :

```bash
cargo build --release
```

L'exécutable sera disponible dans :

```text
target/release/revrust
```

## 📖 Utilisation

Afficher les informations d'un fichier :

```bash
revrust info malware.exe
```

Lister les imports :

```bash
revrust imports malware.exe
```

Afficher les exports :

```bash
revrust exports malware.exe
```

Afficher les sections :

```bash
revrust sections malware.exe
```

Extraire les chaînes de caractères :

```bash
revrust strings malware.exe
```

Calculer l'entropie :

```bash
revrust entropy malware.exe
```

Effectuer un hexdump :

```bash
revrust hexdump malware.exe
```

Désassembler la section `.text` :

```bash
revrust disasm malware.exe
```

Scanner avec YARA :

```bash
revrust yara malware.exe
```

Utiliser des règles YARA personnalisées :

```bash
revrust yara malware.exe -r rules.yar
```

## 🛠️ Technologies

- Rust
- Capstone
- Goblin
- YARA
- Clap
- SHA2
- MD5
- Colored

## 🎯 Objectif

RevRust a été conçu pour offrir un outil de reverse engineering rapide, léger et multiplateforme destiné aux chercheurs en cybersécurité, analystes malware, étudiants et passionnés de rétro-ingénierie.

## 🤝 Contributions

Les contributions sont les bienvenues ! N'hésitez pas à ouvrir une *Issue* pour signaler un bug ou proposer une amélioration, ou à soumettre une *Pull Request*.

## 📜 Licence

Ce projet est distribué sous la **Licence Apache 2.0**.

Vous êtes libre d'utiliser, de modifier et de distribuer ce logiciel, y compris dans un cadre commercial, conformément aux conditions de la licence Apache 2.0.

Consultez le fichier **LICENSE** du dépôt pour connaître l'intégralité des conditions de la licence.

---

⭐ Si ce projet vous est utile, pensez à lui attribuer une étoile sur GitHub !
