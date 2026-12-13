Secure Communication Suite — Project Requirements

Course: CSE461: Cryptography and Security
Institution: Ain Shams University, Faculty of Engineering — Computer and Systems Engineering Dept. (CHEP - Fall 2026)
Project Title: Secure Communication Suite: A Cryptography Application in Python
Team Size: 4–6 students (Configured for 5 members; only one member submits)
Due Date: Friday, December 18, 2026

1. Project Overview

Develop a Secure Communication Suite in Python that integrates cryptographic techniques and security protocols to protect data in transit and at rest for internet services. The suite combines symmetric encryption, asymmetric encryption, cryptographic hashing, key management, and user authentication into a unified, concurrent application.

2. Core Features & Technical Specifications

Module

Specification

Selected Implementation

Block Cipher Module

Symmetric encryption (AES or DES)

AES-EAX (handling nonces and authentication tags)

Public Key Cryptosystem Module

Asymmetric encryption (RSA or ECC)

RSA with appropriate padding (e.g., RSA-OAEP)

Hashing Module

Data integrity checks (SHA-256 or MD5)

SHA-256 hashing and message-integrity verification

Key Management Module

Key generation, distribution, and storage

AES key generation, RSA-protected session-key exchange, secure key storage/retrieval, and key rotation/revocation

Authentication Module

Password-based or certificate-based auth

Password-based authentication (password hashing, secure credential storage, user registration, login, and session management)

Internet Services Security Module

Apply cryptographic modules to secure internet services

Hybrid encryption workflow (AES + RSA + SHA-256) with threaded message processing (EncryptionWorker skeleton)

3. User Stories

As a user, I want to encrypt my messages using a block cipher so that they can be securely transmitted.

As a user, I want to use public key cryptosystems to securely share keys with my communication partner.

As a user, I want to verify the integrity of my received messages using hashing functions.

As a user, I want to manage my cryptographic keys securely.

As a user, I want to authenticate myself to the system to ensure secure access.

As a user, I want to secure my internet services using the provided cryptographic modules.

4. Required Concurrency Pattern (Skeleton Code Reference)

Threaded message processing must build upon the provided EncryptionWorker skeleton:

Uses threading.Thread and queue.Queue (plaintext_queue and ciphertext_queue).

Uses pycryptodome (Crypto.Cipher.AES, Crypto.Random.get_random_bytes).

Encrypts plaintext using AES.MODE_EAX (encrypt_and_digest) and enqueues (ciphertext, tag) (plus nonce handling as needed for decryption).

Terminates cleanly when None is received from plaintext_queue.

5. Project Directory Structure

SecureCommunicationSuite/
├── main.py
├── requirements.txt
├── README.md
├── .gitignore
├── config/
│ └── settings.py
├── src/
│ ├── **init**.py
│ ├── cryptography/
│ │ ├── **init**.py
│ │ ├── symmetric.py
│ │ ├── asymmetric.py
│ │ └── hashing.py
│ ├── key_management/
│ │ ├── **init**.py
│ │ ├── key_generator.py
│ │ ├── key_exchange.py
│ │ └── key_storage.py
│ ├── authentication/
│ │ ├── **init**.py
│ │ ├── password_manager.py
│ │ ├── user_auth.py
│ │ └── session_manager.py
│ ├── communication/
│ │ ├── **init**.py
│ │ ├── secure_sender.py
│ │ ├── secure_receiver.py
│ │ └── message_handler.py
│ └── utils/
│ ├── **init**.py
│ ├── serialization.py
│ └── validators.py
└── tests/
├── test_symmetric.py
├── test_asymmetric.py
├── test_hashing.py
├── test_key_management.py
├── test_authentication.py
└── test_communication.py

6. Five-Member Task Division & Ownership

Workload Distribution at a Glance

Member

Phase 1 (Planning)

Phase 2 (Crypto Modules)

Phase 3 (Key Mgmt & Auth)

Phase 4 (Integration & Testing)

1

AES design & encryption workflow

AES encryption

Key generation

Test AES encryption/decryption, invalid ciphertexts, and nonce handling

2

RSA design & key exchange

RSA cryptosystem

Key exchange

Test RSA operations, public/private key handling, and session-key exchange

3

Hashing & password-security design

SHA-256

Password security

Test hash verification, tampering detection, and password verification

4

Overall architecture & application workflow

Hybrid encryption workflow

Authentication & sessions

Coordinate overall integration; integrate auth with communication workflow; test complete user scenarios

5

Threading, key storage, & communication design

Threaded communication

Key storage & rotation

Integrate threaded communication and key storage; test concurrency and key retrieval

Detailed Member Responsibilities

Member 1 — Symmetric Encryption & Key Generation

Phase 2: Implement AES encryption/decryption using AES-EAX; handle nonces and authentication tags.

Phase 3: Implement cryptographic key generation, including AES key generation and key lifecycle initialization.

Files Owned: src/cryptography/symmetric.py, src/key_management/key_generator.py

Deliverable: Working symmetric encryption/decryption and secure key generation.

Member 2 — Asymmetric Encryption & Key Exchange

Phase 2: Implement RSA public/private key operations using an appropriate padding scheme such as RSA-OAEP.

Phase 3: Implement secure key exchange/distribution by protecting AES session keys with RSA.

Files Owned: src/cryptography/asymmetric.py, src/key_management/key_exchange.py

Deliverable: Working RSA functionality and secure session-key distribution.

Member 3 — Hashing & Credential Security

Phase 2: Implement SHA-256 hashing and message-integrity verification.

Phase 3: Implement password hashing, secure credential storage, and password verification.

Files Owned: src/cryptography/hashing.py, src/authentication/password_manager.py

Deliverable: Message-integrity checking and secure password management.

Member 4 — Cryptographic Integration & Authentication

Phase 2: Implement the hybrid-encryption workflow combining AES, RSA, and SHA-256 into a secure message format.

Phase 3: Implement user registration, login, authentication, and session management.

Files Owned: src/communication/message_handler.py, src/authentication/user_auth.py, src/authentication/session_manager.py

Deliverable: Integrated encryption workflow and functioning authentication system.

Member 5 — Concurrent Communication & Key Storage

Phase 2: Implement threaded message processing using the provided EncryptionWorker skeleton as a starting point; handle plaintext and ciphertext queues.

Phase 3: Implement secure key storage, retrieval, and key rotation/revocation mechanisms.

Files Owned: src/communication/secure_sender.py, src/communication/secure_receiver.py, src/key_management/key_storage.py

Deliverable: Concurrent message processing and secure key persistence/lifecycle management.

Note: Shared interfaces, end-to-end testing, bug fixing, code reviews, documentation assembly, and final demonstrations are collective team responsibilities.

7. Project Phases, Deliverables & Key Questions

Phase 1: Design and Planning

Workflow: Agree on interfaces (function signatures, expected inputs/outputs, data formats, and module responsibilities) before implementation.

Deliverables: Project plan, software requirements specification (SRS), and design documents.

Questions to Answer:

What are the key components of the Secure Communication Suite?

What cryptographic techniques will be used in the project?

What are the main functions of each module in the suite?

Phase 2: Development of Cryptographic Modules

Workflow: Members 1–3 implement cryptographic primitives; Members 4–5 develop integration and concurrency components against agreed interfaces.

Deliverables: Working code for block cipher, public key cryptosystem, and hashing modules.

Questions to Answer:

How does the block cipher module work?

What is the role of the public key cryptosystem module?

How does the hashing module ensure data integrity?

Phase 3: Development of Key Management and Authentication Modules

Workflow: Implement key generation, exchange, storage, password management, and sessions, then integrate them with Phase 2 components.

Deliverables: Working code for key management and authentication modules.

Questions to Answer:

How does the key management module secure key distribution and storage?

What authentication mechanisms are implemented in the authentication module?

How does the authentication module verify user identities?

Phase 4: Integration and Testing

Workflow: Merge modules, test individual components and complete communication workflows, resolve bugs, and prepare the demonstration.

Deliverables: Fully integrated Secure Communication Suite, test cases, and test results.

Questions to Answer:

How are the different modules integrated into the Secure Communication Suite?

What types of tests were conducted on the suite?

How does the suite secure internet services?

8. Software Engineering & Submission Requirements

Practices: Use version control (Git), conduct code reviews, hold regular team meetings, and perform end-of-phase presentations/demonstrations.

Submission Format:

Final Report in Word (.docx) and PDF (.pdf) formats.

Complete project source code as a .zip file.

Due Date: Friday, December 18, 2026.

9. Assessment & Marking Criteria

Presentation (PPT) Rubric

Relevance & Organization of Ideas (50%): Wide and deep topic coverage, fully developed main points, clear structure, no repetition.

Answering Questions (30%): Correct and to-the-point answers.

Presentation Language (20%): Proper language and technical vocabulary.

Final Report Rubric

Literature Survey (25%): Critical evaluation and synthesis of relevant issues and materials.

Research Objectives (25%): Clearly defined research problem with well-structured objectives.

Research Methodology (25%): Clear and relevant methodology with complete implementation.

Results & Analysis of Conclusions (25%): Excellent analysis of results and complete, relevant conclusions.
