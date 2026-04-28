
**PART A — Understanding and Exploiting Database Extensions**

**Part A(i) — What Are Database Extensions? \[0.5 Mark\]**

Database extensions are add-on modules or plugins that expand the built-in functionality of a relational database management system (RDBMS) such as MySQL or PostgreSQL. They can introduce new data types, custom functions, or even system-level capabilities — for example, MySQL supports User Defined Functions (UDFs) that can be compiled as shared libraries and dynamically loaded at runtime. PostgreSQL similarly offers extensions like pg\_exec and the COPY TO/FROM PROGRAM command, which can invoke shell commands directly from the database engine.

These extensions pose a significant security risk when enabled without proper access controls because they can allow an attacker who has gained database access to break out of the database layer and execute arbitrary commands on the underlying operating system. In misconfigured environments where the database runs as a privileged account (such as root) and where no restrictions are placed on file access (secure\_file\_priv is empty), even built-in functions like LOAD\_FILE() become powerful tools for reading sensitive system files such as /etc/passwd and /etc/shadow. Without enforcing least privilege and strictly auditing which extensions and built-in capabilities are available, a database-level compromise can rapidly escalate to complete server takeover.

**Part A(ii) — Practical Task: Exploiting a Vulnerable Extension \[1.5 Marks\]**

**Step 1 — Connecting to the MySQL Database Service**

The following command was executed on the Kali Linux attacker machine to connect to the MySQL service running on Metasploitable2. The \--ssl=0 flag was necessary because MySQL 5.0.51a does not support modern TLS negotiation:

mysql \-h 192.168.56.5 \-u root \-p \--ssl=0

When prompted for a password, Enter was pressed with no input — confirming that the MySQL root account had no password, a critical security misconfiguration. The connection succeeded and the MySQL monitor prompt was presented.

![][image1]

*Figure 1: Metasploit UDF exploit attempt confirming target MySQL at 192.168.56.5:3306 (mysql\_udf\_payload module)*

**Step 2 — Enumerating Users, Databases, and UDF Status**

After successfully connecting, the following SQL commands were run to enumerate the environment and check for any loaded User Defined Functions:

SHOW DATABASES;

SELECT user, host, password FROM mysql.user;

SELECT \* FROM mysql.func;

SHOW VARIABLES LIKE 'secure\_file\_priv';

Key findings from this enumeration phase:

* Three user accounts existed: root, debian-sys-maint, and guest — all with empty password fields

* The mysql.func table was empty, confirming no pre-loaded UDFs (e.g., sys\_exec was not present)

* The secure\_file\_priv variable was empty — meaning MySQL had NO restriction on which directories it could read or write on the filesystem

* Seven databases were identified including dvwa, metasploit, and owasp10

![][image2]

*Figure 2: User accounts (all empty passwords), mysql.func table (empty — no UDFs loaded), and secure\_file\_priv misconfiguration confirmed*

**Step 3 — OS-Level File Read via LOAD\_FILE() Built-in**

Since sys\_exec was not pre-loaded, the MySQL built-in function LOAD\_FILE() was used to demonstrate OS-level file access. Because secure\_file\_priv was completely unrestricted (empty value), MySQL had read access to the entire filesystem. The following command was executed:

SELECT load\_file('/etc/passwd');

This query successfully returned the full contents of /etc/passwd — a sensitive Linux system file listing all user accounts and their home directories. This demonstrates that even without a UDF, the LOAD\_FILE() built-in function serves as a powerful file-read exploit when secure\_file\_priv is misconfigured. The output revealed system accounts including msfadmin, postgres, user, and service.

![][image3]

*Figure 3: SELECT load\_file('/etc/passwd') executed — OS-level file read confirmed via MySQL built-in function*

![][image4]

*Figure 4: Full /etc/passwd contents returned — all system user accounts including msfadmin, postgres, user, and service are exposed*

**Step 4 — Metasploit Framework Confirmation**

The Metasploit Framework was also used to attempt UDF loading and credential dumping via the mysql\_udf\_payload exploit and the mysql\_hashdump and mysql\_login auxiliary modules. The mysql\_login scanner confirmed the target as MySQL version 5.0.51a at 192.168.56.5:3306. The UDF payload timed out due to version incompatibility with the old MySQL build; however, the manual LOAD\_FILE() exploitation above fully demonstrates the OS-level data exposure vulnerability.

![][image5]

*Figure 5: Metasploit mysql\_hashdump and mysql\_login auxiliary modules — MySQL version 5.0.51a confirmed at 192.168.56.5:3306*

**Summary of Vulnerable Findings**

| Finding | Detail | Risk Level |
| ----- | ----- | ----- |
| No root password | MySQL root account has empty password — unauthenticated access | Critical |
| secure\_file\_priv empty | No filesystem read/write restriction configured | Critical |
| LOAD\_FILE() unrestricted | /etc/passwd successfully read via SQL query | Critical |
| MySQL version 5.0.51a | End-of-life, unpatched, no SSL/TLS support | High |
| Guest account (no password) | Additional unauthenticated access vector | Medium |

**Part A(iii) — Post-Exploitation Pivot \[1 Mark\]**

Once database access has been established on a misconfigured server such as Metasploitable2, an attacker can take the following post-exploitation steps to escalate privileges and pivot further into the network:

**Step 1 — Credential Harvesting:** Using LOAD\_FILE(), the attacker reads /etc/passwd and attempts to read /etc/shadow (accessible if MySQL runs as root) to obtain hashed OS passwords. These hashes are then cracked offline using tools such as John the Ripper or Hashcat, recovering plaintext passwords for accounts including msfadmin, user, and service.

**Step 2 — Configuration File Extraction:** The attacker reads web application configuration files (e.g., /var/www/dvwa/config/config.inc.php) via LOAD\_FILE() to extract hardcoded database credentials and API keys. These credentials are frequently reused across multiple services and provide additional entry points into the environment.

**Step 3 — Lateral Movement:** Using the harvested credentials, the attacker attempts SSH login directly to Metasploitable2 (ssh msfadmin@192.168.56.5) or uses those credentials to authenticate to other machines on the same network segment, exploiting password reuse to spread across systems.

**Step 4 — Persistence:** If MySQL runs as root, the attacker can use a loaded UDF (sys\_exec) or a writable cron directory to install a reverse shell that reconnects to the attacker on a schedule. Alternatively, an SSH authorized\_keys entry can be written to gain persistent, password-free remote access to the server.

**Step 5 — Privilege Escalation:** By reading SUID binary lists and kernel version information via LOAD\_FILE(), the attacker identifies local privilege escalation paths. Combined with the mysql service running as root on Metasploitable2, all commands executed through a UDF already run as root — meaning the attacker immediately achieves full operating system control.

**PART B — Securing Database Configurations**

**Part B(i) — Four Mitigation Strategies \[1.5 Marks\]**

**Strategy 1 — Disable Unused Extensions and Dangerous Built-in Functions**

Database administrators should audit and remove all unnecessary UDFs and restrict dangerous built-in functions such as LOAD\_FILE() and SELECT INTO OUTFILE. Any loaded UDFs should be dropped immediately using DROP FUNCTION IF EXISTS sys\_exec; and the MySQL plugin/UDF directory should be made non-writable by the MySQL service account. This eliminates the primary attack surface exploited in UDF-based OS command execution — if the dangerous function does not exist, it cannot be weaponised. Reviewing the mysql.func table regularly ensures no unauthorised functions have been loaded.

**Strategy 2 — Enforce the Principle of Least Privilege**

The MySQL service should never run as the root operating system user, and all database accounts should be granted only the minimum permissions required for their specific function. Application service accounts should have only SELECT, INSERT, UPDATE, and DELETE rights on their designated tables — never FILE, SUPER, or GRANT privileges. The FILE privilege specifically enables LOAD\_FILE() and SELECT INTO OUTFILE operations; revoking it from all non-administrative accounts completely prevents this class of filesystem exploitation without affecting normal application functionality.

**Strategy 3 — Configure secure\_file\_priv and Restrict Network Access**

The secure\_file\_priv system variable must be set to a specific, restricted directory (e.g., secure\_file\_priv=/tmp/mysql\_exports/) in /etc/mysql/my.cnf, ensuring MySQL can only read and write files within that controlled path. Simultaneously, MySQL should be configured to bind only to localhost using bind-address=127.0.0.1 so port 3306 is not exposed to the network. Firewall rules (e.g., UFW or iptables) should be configured to ensure only the application server's IP address can reach the database port, preventing direct external database connections entirely.

**Strategy 4 — Enforce Strong Authentication and Keep Software Updated**

All database accounts must have strong, unique passwords — the most critical finding in this assessment was the root account having no password whatsoever. Empty password accounts should be immediately secured using ALTER USER 'root'@'localhost' IDENTIFIED BY '\<strong-password\>'; and wildcard host entries (host \= '%') should be replaced with specific, restrictive host values. Furthermore, MySQL 5.0.51a is severely outdated and unsupported; upgrading to a current LTS release of MySQL or MariaDB ensures security patches are applied, modern authentication plugins are available, and TLS encryption can be enforced for all database connections.

**Part B(ii) — Professional Security Report \[0.5 Mark\]**

**CONFIDENTIAL CLIENT SECURITY ADVISORY**

| Field | Detail |
| ----- | ----- |
| Assessment Date | 28 April 2026 |
| Target System | Production MySQL Server (192.168.56.5) |
| MySQL Version | 5.0.51a-3ubuntu5 (End of Life) |
| Severity Rating | CRITICAL |
| Prepared By | Security Assessment Team |

During a security assessment of the client's production MySQL server, it was discovered that the MySQL root account had no password configured and was accessible from any host, and that the LOAD\_FILE() built-in function was fully unrestricted due to the secure\_file\_priv variable being left empty. This allowed the assessor to retrieve the complete contents of the server's /etc/passwd file using a single SQL query — without any specialised exploit tools — confirming that an attacker with network access to port 3306 can read arbitrary operating system files directly through the database service.

The risk to the business is critical: this misconfiguration allows an attacker to harvest system user account information, extract hardcoded credentials from application configuration files, and leverage those credentials to escalate to full server compromise — placing all customer data, internal systems, and business-critical databases at immediate risk of breach, exfiltration, and ransomware. The combination of unauthenticated root access, unrestricted filesystem read permissions, and a severely outdated, end-of-life database version (MySQL 5.0.51a) means this server is fully exploitable with minimal attacker skill or time.

The following immediate remediation steps must be taken without delay: (1) Set a strong, unique password on all MySQL accounts, especially root, using ALTER USER; (2) Restrict all accounts to localhost or specific trusted IPs by removing wildcard host entries; (3) Set secure\_file\_priv to a restricted directory in /etc/mysql/my.cnf and restart MySQL; (4) Bind MySQL to 127.0.0.1 using bind-address and enforce firewall rules to block external access to port 3306; (5) Plan and execute an urgent upgrade from MySQL 5.0.51a to a current, supported database version. A verification penetration test should be scheduled within 30 days of remediation to confirm all identified vulnerabilities have been resolved.