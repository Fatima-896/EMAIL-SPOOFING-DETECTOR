#include <iostream>
#include <string>
using namespace std;

// ── TERMINAL COLOR CODES ──────────────────────────────
// These are ANSI escape codes that add color in the terminal
#define RESET   "\033[0m"
#define BOLD    "\033[1m"
#define RED     "\033[1;31m"
#define GREEN   "\033[1;32m"
#define YELLOW  "\033[1;33m"
#define CYAN    "\033[1;36m"
#define WHITE   "\033[1;37m"
#define BLUE    "\033[1;34m"

// ── STEP 1: STORE EMAIL HEADER INFORMATION ────────────
string from_email    = "";
string return_path   = "";
string reply_to      = "";
string message_id    = "";
string received_ip   = "";
string subject       = "";
int risk_score = 0;

// Example: "user@paypal.com" --> "paypal.com"
string getDomain(string email)
{
    int at_position = email.find("@");
    if (at_position != string::npos)
    {
        return email.substr(at_position + 1);
    }
    return email;
}

// Example: "mail.paypal.com" and "paypal.com" -> MATCH
bool doDomainsMatch(string domain1, string domain2)
{
    if (domain1.find(domain2) != string::npos) return true;
    if (domain2.find(domain1) != string::npos) return true;
    return false;
}

// ── HELPER: Print a divider line ─────────────────────
void printLine()
{
    cout << CYAN << "  ========================================" << RESET << "\n";
}

// ── STEP 2: INPUT ─────────────────────────────────────
void getEmailHeader()
{
    printLine();
    cout << CYAN << "    ENTER EMAIL HEADER INFORMATION\n";
    printLine();
    cout << RESET << "  (Copy these values from the raw email header)\n\n";

    cout << BLUE << "  From        : " << RESET;
    getline(cin, from_email);

    cout << BLUE << "  Return-Path : " << RESET;
    getline(cin, return_path);

    cout << BLUE << "  Reply-To    : " << RESET;
    getline(cin, reply_to);

    cout << BLUE << "  Message-ID  : " << RESET;
    getline(cin, message_id);

    cout << BLUE << "  Received IP : " << RESET;
    getline(cin, received_ip);

    cout << BLUE << "  Subject     : " << RESET;
    getline(cin, subject);
}

// ── STEP 3: SAMPLE DATA ───────────────────────────────
void loadSampleLegitimate()
{
    from_email  = "support@google.com";
    return_path = "bounces@google.com";
    reply_to    = "";
    message_id  = "<msg123@mail.google.com>";
    received_ip = "172.217.14.5";
    subject     = "Your Google account security alert";
}

void loadSampleSpoofed()
{
    from_email  = "security@paypal.com";
    return_path = "hacker@phishing-site.ru";
    reply_to    = "steal@attacker-mail.com";
    message_id  = "<msg@totally-not-paypal.xyz>";
    received_ip = "45.33.67.89";
    subject     = "URGENT: Your account is suspended! Verify immediately";
}

// ── STEP 4: CHECKS ────────────────────────────────────

void checkFromField()
{
    cout << BOLD << "\n  -- CHECK 1: From Field --" << RESET << "\n";
    if (from_email == "")
    {
        cout << RED << "  [FAIL] " << RESET << "No sender found! Legitimate emails always have a From address.\n";
        risk_score += 30;
    }
    else
    {
        cout << GREEN << "  [PASS] " << RESET << "Sender found: " << from_email << "\n";
    }
}

void checkFromVsReturnPath()
{
    cout << BOLD << "\n  -- CHECK 2: From vs Return-Path --" << RESET << "\n";
    if (return_path == "")
    {
        cout << YELLOW << "  [WARN] " << RESET << "Return-Path is missing. Legitimate servers always set this.\n";
        risk_score += 15;
        return;
    }
    string from_domain   = getDomain(from_email);
    string return_domain = getDomain(return_path);
    cout << "    From domain       : " << CYAN << from_domain << RESET << "\n";
    cout << "    Return-Path domain: " << CYAN << return_domain << RESET << "\n";
    if (doDomainsMatch(from_domain, return_domain))
    {
        cout << GREEN << "  [PASS] " << RESET << "Domains match! Email likely came from who it claims.\n";
    }
    else
    {
        cout << RED << "  [FAIL] " << RESET << "MISMATCH! Email CLAIMS to be from '" << from_domain
             << "' but actually came from '" << return_domain << "'\n";
        cout << RED << "         --> This is the #1 sign of email spoofing!\n" << RESET;
        risk_score += 35;
    }
}

void checkReplyTo()
{
    cout << BOLD << "\n  -- CHECK 3: Reply-To Field --" << RESET << "\n";
    if (reply_to == "")
    {
        cout << BLUE << "  [INFO] " << RESET << "No Reply-To field. This is normal.\n";
        return;
    }
    string from_domain  = getDomain(from_email);
    string reply_domain = getDomain(reply_to);
    cout << "    From domain     : " << CYAN << from_domain << RESET << "\n";
    cout << "    Reply-To domain : " << CYAN << reply_domain << RESET << "\n";
    if (doDomainsMatch(from_domain, reply_domain))
    {
        cout << GREEN << "  [PASS] " << RESET << "Reply-To domain matches From domain.\n";
    }
    else
    {
        cout << YELLOW << "  [WARN] " << RESET << "Reply-To goes to a DIFFERENT domain: '" << reply_domain << "'\n";
        cout << YELLOW << "         --> Your reply will go to the attacker, not the real sender!\n" << RESET;
        risk_score += 25;
    }
}

void checkMessageID()
{
    cout << BOLD << "\n  -- CHECK 4: Message-ID Domain --" << RESET << "\n";
    if (message_id == "")
    {
        cout << YELLOW << "  [WARN] " << RESET << "Message-ID is missing. Real mail servers always add one.\n";
        risk_score += 10;
        return;
    }
    string mid_domain  = getDomain(message_id);
    string from_domain = getDomain(from_email);
    if (!mid_domain.empty() && mid_domain.back() == '>')
    {
        mid_domain.pop_back();
    }
    cout << "    From domain       : " << CYAN << from_domain << RESET << "\n";
    cout << "    Message-ID domain : " << CYAN << mid_domain  << RESET << "\n";
    if (doDomainsMatch(from_domain, mid_domain))
    {
        cout << GREEN << "  [PASS] " << RESET << "Message-ID domain matches From domain.\n";
    }
    else
    {
        cout << RED << "  [FAIL] " << RESET << "Message-ID domain '" << mid_domain
             << "' does NOT match From domain '" << from_domain << "'\n";
        cout << RED << "         --> Real mail servers use their own domain in Message-ID.\n" << RESET;
        risk_score += 20;
    }
}

void checkSubjectKeywords()
{
    cout << BOLD << "\n  -- CHECK 5: Subject Line Keywords --" << RESET << "\n";
    string subject_lower = subject;
    for (int i = 0; i < (int)subject_lower.size(); i++)
    {
        subject_lower[i] = tolower(subject_lower[i]);
    }
    string keywords[] =
    {
        "urgent", "suspended", "verify", "immediately",
        "account locked", "you have won", "click here",
        "act now", "limited time", "unusual activity"
    };
    int keyword_count = 10;
    bool found = false;
    for (int i = 0; i < keyword_count; i++)
    {
        if (subject_lower.find(keywords[i]) != string::npos)
        {
            cout << YELLOW << "  [WARN] " << RESET << "Suspicious keyword found: '" << keywords[i] << "'\n";
            cout << YELLOW << "         --> Attackers create urgency so you don't think carefully.\n" << RESET;
            risk_score += 10;
            found = true;
            break;
        }
    }
    if (!found)
    {
        cout << GREEN << "  [PASS] " << RESET << "No suspicious urgency keywords found in subject.\n";
    }
}

// ── STEP 5: REPORT ────────────────────────────────────
void showReport()
{
    cout << "\n";
    printLine();
    cout << BOLD << WHITE << "           FINAL SECURITY REPORT\n" << RESET;
    printLine();

    cout << "  Email from  : " << CYAN << from_email << RESET << "\n";
    cout << "  Subject     : " << CYAN << subject    << RESET << "\n";
    cout << "  Risk Score  : ";

    // Color the score itself based on level
    if      (risk_score == 0)   cout << GREEN;
    else if (risk_score <= 20)  cout << GREEN;
    else if (risk_score <= 45)  cout << YELLOW;
    else                        cout << RED;
    cout << risk_score << " / 100" << RESET << "\n";

    // Visual risk bar
    cout << "  Risk Level  : [";
    int bars = risk_score / 5;
    for (int i = 0; i < 20; i++)
    {
        if (i < bars)
        {
            if      (risk_score <= 20) cout << GREEN  << "#" << RESET;
            else if (risk_score <= 45) cout << YELLOW << "#" << RESET;
            else                       cout << RED    << "#" << RESET;
        }
        else cout << "-";
    }
    cout << "]\n";

    // Verdict
    cout << BOLD << "\n  --- VERDICT ---\n" << RESET;
    if (risk_score == 0)
        cout << GREEN  << BOLD << "  RESULT: SAFE - This email appears legitimate.\n"                   << RESET;
    else if (risk_score <= 20)
        cout << GREEN  << BOLD << "  RESULT: LOW RISK - Mostly fine, but stay alert.\n"                << RESET;
    else if (risk_score <= 45)
        cout << YELLOW << BOLD << "  RESULT: MODERATE RISK - Be careful. Do not click links.\n"        << RESET;
    else if (risk_score <= 70)
        cout << RED    << BOLD << "  RESULT: HIGH RISK - Likely spoofed. Do NOT trust this email.\n"   << RESET;
    else
        cout << RED    << BOLD << "  RESULT: CRITICAL - This email is almost certainly SPOOFED!\n"     << RESET;

    // Advice
    cout << BOLD << "\n  --- WHAT TO DO ---\n" << RESET;
    if (risk_score > 45)
    {
        cout << RED << "  - Do NOT click any links in this email\n";
        cout << "  - Do NOT give personal or financial information\n";
        cout << "  - Contact the real company via their official website\n";
        cout << "  - Report this email as spam or phishing\n" << RESET;
    }
    else
    {
        cout << GREEN << "  - Email looks safe, but always be careful with links\n" << RESET;
    }

    printLine();
}

// ── MAIN ──────────────────────────────────────────────
int main()
{
    printLine();
    cout << BOLD << CYAN << "    EMAIL SPOOFING DETECTION SYSTEM\n" << RESET;
    cout << WHITE << "    Fatima Khalid | BITF24M020\n" << RESET;
    printLine();

    cout << "\n  Choose an option:\n";
    cout << GREEN  << "    1. Use sample LEGITIMATE email (Google)\n" << RESET;
    cout << RED    << "    2. Use sample SPOOFED email (Fake PayPal)\n" << RESET;
    cout << YELLOW << "    3. Enter your own email header manually\n" << RESET;
    cout << "\n  Your choice: ";

    int choice;
    cin >> choice;
    cin.ignore();

    if (choice == 1)
    {
        loadSampleLegitimate();
        cout << GREEN << "\n  [Using sample: Legitimate Google email]\n" << RESET;
    }
    else if (choice == 2)
    {
        loadSampleSpoofed();
        cout << RED << "\n  [Using sample: Spoofed PayPal email]\n" << RESET;
    }
    else
    {
        getEmailHeader();
    }

    cout << "\n";
    printLine();
    cout << BOLD << CYAN << "    RUNNING SECURITY CHECKS...\n" << RESET;
    printLine();

    checkFromField();
    checkFromVsReturnPath();
    checkReplyTo();
    checkMessageID();
    checkSubjectKeywords();

    showReport();
    return 0;
}