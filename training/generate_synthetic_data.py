import pandas as pd
import os

os.makedirs("dataset", exist_ok=True)

# Expanded Message Dataset (SMS, WhatsApp, Email)
msg_data = [
    # Legitimate (0)
    ("Hi, your order has shipped and will arrive tomorrow.", 0),
    ("Your appointment is confirmed for Monday at 10 AM.", 0),
    ("Hey, are we still meeting for lunch at 1 PM?", 0),
    ("Reminder: your utility bill is due at the end of the month.", 0),
    ("The team meeting has been moved to 3 PM in conference room B.", 0),
    ("Your table reservation at the Italian place is confirmed for 7 PM.", 0),
    ("Please review the document I sent over and let me know your thoughts.", 0),
    ("Happy birthday! Hope you have a great day.", 0),
    ("Can you pick up some milk on your way home?", 0),
    ("The movie starts at 8 PM, I'll book the tickets now.", 0),
    ("Your flight to New York departs at Gate 12 at 9:30 AM.", 0),
    ("Thanks for your help yesterday, I really appreciate it.", 0),
    ("Don't forget to bring your umbrella, it might rain today.", 0),
    ("The project deadline has been extended to next Friday.", 0),
    ("I've updated the shared spreadsheet with the latest numbers.", 0),
    ("Let's catch up over coffee this weekend if you're free.", 0),
    ("Your subscription will auto-renew next month.", 0),
    ("Please find the monthly report attached to this email.", 0),
    ("The package was delivered to your front porch at 2:15 PM.", 0),
    ("Join us for the webinar on digital marketing tomorrow at 2 PM.", 0),

    # Scam/Suspicious (1)
    ("URGENT: Your bank account has been suspended. Verify your OTP 483920 immediately at secure-bank.tk.", 1),
    ("Congratulations! You won a $1,000,000 lottery. Claim your prize now by sending your bank details.", 1),
    ("Your Netflix payment failed. Update your credit card info immediately at netflix-billing.xyz.", 1),
    ("This is the IRS. You owe back taxes. Pay immediately via gift card to avoid arrest.", 1),
    ("Click the link to see who viewed your profile: http://bit.ly/2k3j4h", 1),
    ("Your Apple ID has been locked. Confirm your password and credit card at apple-support.tk.", 1),
    ("Earn $5,000 weekly working from home! No experience needed. Sign up at easy-money.xyz.", 1),
    ("We detected unusual activity. Send your PIN and OTP to verify your SBI account.", 1),
    ("Your parcel is held at customs. Pay the $2.99 shipping fee here: http://tinyurl.com/parcel-fee", 1),
    ("You have been selected for a private job offer. Send your Aadhaar and bank passbook photo.", 1),
    ("Final warning: Your Windows license is expired. Call this toll-free number immediately: 1-800-555-0199.", 1),
    ("Claim your free iPhone 15 now! Just pay a small shipping fee at apple-rewards.gq.", 1),
    ("Your crypto wallet is compromised. Send your seed phrase to this secure address to recover funds.", 1),
    ("Get a personal loan instantly with 0% interest. Apply with your PAN card at quick-loan.click.", 1),
    ("Your electricity will be cut off in 30 minutes. Pay now at fake-bill-pay.com to avoid disconnection.", 1),
    ("You have an unclaimed refund of $450. Provide your card details to process the refund at irs-refund.ml.", 1),
    ("URGENT: Your WhatsApp will be deleted in 24 hours. Forward this message to 10 contacts to stay active.", 1),
    ("I am stuck in a foreign country and lost my wallet. Please send money urgently to this account.", 1),
    ("Your Google account storage is full. Verify your credentials at google-storage-support.cf.", 1),
    ("Blackmail: I have compromising photos of you. Send 5 BTC to this wallet or I will release them.", 1),
]

df_msg = pd.DataFrame(msg_data, columns=["message", "label"])
df_msg.to_csv("dataset/sms_dataset.csv", index=False)
print(f"Saved dataset/sms_dataset.csv with {len(df_msg)} rows.")

# Expanded URL Dataset
url_rows = []
legit_domains = ["google.com", "wikipedia.org", "github.com", "amazon.com", "microsoft.com", "apple.com", "netflix.com", "linkedin.com", "yahoo.com", "reddit.com"]
for d in legit_domains:
    url_rows.append((f"https://www.{d}/search?q=hello", 0))
    url_rows.append((f"https://{d}/login", 0))
    url_rows.append((f"http://{d}/page/1", 0))

phish_urls = [
    "http://paypal-verify.tk/login",
    "https://192.168.1.1/account/verify",
    "http://apple-support.secure-login.xyz/otp",
    "https://www.netflix-billing-update.com/pay",
    "http://bit.ly/3x4y5z",
    "https://sbi.co.in.verify-user.gq/session",
    "http://amazon-order-help.com/refund",
    "https://microsoft-365-login.ml/auth",
    "http://www.facebook-security-check.click/confirm",
    "https://hdfcbank.net-login-support.top/verify"
]
for u in phish_urls:
    url_rows.append((u, 1))

df_url = pd.DataFrame(url_rows, columns=["url", "label"])
df_url.to_csv("dataset/url_dataset.csv", index=False)
print(f"Saved dataset/url_dataset.csv with {len(df_url)} rows.")