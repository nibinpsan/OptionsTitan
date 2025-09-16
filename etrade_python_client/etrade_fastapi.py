import os
import json
import configparser
import webbrowser
from fastapi import FastAPI, Request, Form, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from rauth import OAuth1Service
from requests_oauthlib import OAuth1
import requests
from apscheduler.schedulers.background import BackgroundScheduler
import xml.dom.minidom
import xmltodict
from fastapi import Query

app = FastAPI()
templates = Jinja2Templates(directory="templates")

CONFIG_PATH = 'config.ini'
TOKEN_PATH = 'tokens.json'

config = configparser.ConfigParser()
config.read(CONFIG_PATH)
CONSUMER_KEY = config["DEFAULT"]["CONSUMER_KEY"]
CONSUMER_SECRET = config["DEFAULT"]["CONSUMER_SECRET"]
BASE_URL = config["DEFAULT"]["SANDBOX_BASE_URL"]

REQUEST_TOKEN_URL = "https://apisb.etrade.com/oauth/request_token"
ACCESS_TOKEN_URL = "https://apisb.etrade.com/oauth/access_token"
AUTHORIZE_URL = "https://us.etrade.com/e/t/etws/authorize?key={}&token={}"
RENEW_URL = "https://apisb.etrade.com/oauth/renew_access_token"

def pretty_xml(xml_string):
    try:
        dom = xml.dom.minidom.parseString(xml_string)
        return dom.toprettyxml()
    except Exception:
        return xml_string
def save_tokens(token, secret):
    with open(TOKEN_PATH, "w") as f:
        json.dump({"access_token": token, "access_token_secret": secret}, f)

def load_tokens():
    if os.path.exists(TOKEN_PATH):
        with open(TOKEN_PATH, "r") as f:
            data = json.load(f)
            return data["access_token"], data["access_token_secret"]
    return None, None

def renew_access_token():
    access_token, access_token_secret = load_tokens()
    if not access_token or not access_token_secret:
        print("No tokens to renew.")
        return
    auth = OAuth1(CONSUMER_KEY, CONSUMER_SECRET, access_token, access_token_secret)
    response = requests.get(RENEW_URL, auth=auth)
    if response.status_code == 200:
        from urllib.parse import parse_qs
        resp_data = parse_qs(response.text)
        new_token = resp_data.get('oauth_token', [None])[0]
        new_secret = resp_data.get('oauth_token_secret', [None])[0]
        if new_token and new_secret:
            save_tokens(new_token, new_secret)
            print("Token renewed successfully.")
        else:
            print("Token renewal response did not contain new tokens.")
    else:
        print(f"Failed to renew token: {response.status_code}")
        print(response.text)

# Schedule token renewal every 90 minutes
scheduler = BackgroundScheduler()
scheduler.add_job(renew_access_token, 'interval', minutes=90)
scheduler.start()

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, accountIdKey: str = None):
    access_token, access_token_secret = load_tokens()
    if not access_token or not access_token_secret:
        return RedirectResponse("/login", status_code=303)
    auth = OAuth1(CONSUMER_KEY, CONSUMER_SECRET, access_token, access_token_secret)
    # Get account list
    url = f"{BASE_URL}/v1/accounts/list.json"
    response = requests.get(url, auth=auth)
    if response.status_code != 200:
        return HTMLResponse(f"Error: {response.status_code}<br>{response.text}")
    accounts = response.json().get("AccountListResponse", {}).get("Accounts", {}).get("Account", [])
    if not accounts:
        return HTMLResponse("No accounts found.")

    # Select account from dropdown or default to first
    selected_account = None
    if accountIdKey:
        for account in accounts:
            if account.get("accountIdKey") == accountIdKey:
                selected_account = account
                break
    if not selected_account:
        selected_account = accounts[0]
        accountIdKey = selected_account.get("accountIdKey")

    # Get portfolio for selected account
    portfolio_url = f"{BASE_URL}/v1/accounts/{accountIdKey}/portfolio"
    portfolio_response = requests.get(portfolio_url, auth=auth)
    positions = []
    error_msg = None
    try:
        # Try JSON first
        portfolio_json = portfolio_response.json()
        positions = portfolio_json.get("PortfolioResponse", {}).get("AccountPortfolio", [{}])[0].get("Position", [])
    except Exception:
        # Try XML
        try:
            portfolio_xml = xmltodict.parse(portfolio_response.text)
            account_portfolio = portfolio_xml.get("PortfolioResponse", {}).get("AccountPortfolio", {})
            # Handle single or multiple positions
            positions = account_portfolio.get("Position", [])
            if isinstance(positions, dict):
                positions = [positions]
        except Exception:
            error_msg = "Could not parse portfolio response."

    return templates.TemplateResponse(
        "portfolio.html",
        {
            "request": request,
            "accounts": accounts,
            "selected_account": selected_account,
            "positions": positions,
            "selected_accountIdKey": accountIdKey,
            "error_msg": error_msg
        }
    )

@app.get("/login", response_class=HTMLResponse)
async def login(request: Request):
    etrade = OAuth1Service(
        name="etrade",
        consumer_key=CONSUMER_KEY,
        consumer_secret=CONSUMER_SECRET,
        request_token_url=REQUEST_TOKEN_URL,
        access_token_url=ACCESS_TOKEN_URL,
        authorize_url=AUTHORIZE_URL,
        base_url=BASE_URL
    )
    request_token, request_token_secret = etrade.get_request_token(params={"oauth_callback": "oob", "format": "json"})
    # Save tokens in a file for simplicity (could use session/cookie)
    with open("oauth_tmp.json", "w") as f:
        json.dump({"request_token": request_token, "request_token_secret": request_token_secret}, f)
    auth_url = AUTHORIZE_URL.format(CONSUMER_KEY, request_token)
    webbrowser.open(auth_url)
    return templates.TemplateResponse("verify.html", {"request": request})

@app.post("/verify")
async def verify(verifier: str = Form(...)):
    with open("oauth_tmp.json", "r") as f:
        data = json.load(f)
        request_token = data["request_token"]
        request_token_secret = data["request_token_secret"]
    etrade = OAuth1Service(
        name="etrade",
        consumer_key=CONSUMER_KEY,
        consumer_secret=CONSUMER_SECRET,
        request_token_url=REQUEST_TOKEN_URL,
        access_token_url=ACCESS_TOKEN_URL,
        authorize_url=AUTHORIZE_URL,
        base_url=BASE_URL
    )
    session = etrade.get_auth_session(request_token, request_token_secret, params={"oauth_verifier": verifier})
    from urllib.parse import parse_qs
    token_data = parse_qs(session.access_token_response.text)
    access_token = token_data.get('oauth_token', [None])[0]
    access_token_secret = token_data.get('oauth_token_secret', [None])[0]
    save_tokens(access_token, access_token_secret)
    return RedirectResponse("/", status_code=303)

@app.get("/list_accounts", response_class=HTMLResponse)
async def list_accounts(request: Request):
    access_token, access_token_secret = load_tokens()
    if not access_token or not access_token_secret:
        return RedirectResponse("/", status_code=303)
    auth = OAuth1(CONSUMER_KEY, CONSUMER_SECRET, access_token, access_token_secret)
    url = f"{BASE_URL}/v1/accounts/list.json"
    response = requests.get(url, auth=auth)
    if response.status_code != 200:
        return HTMLResponse(f"Error: {response.status_code}<br>{response.text}")

    data = response.json()
    accounts = data.get("AccountListResponse", {}).get("Accounts", {}).get("Account", [])

    return templates.TemplateResponse(
        "list_accounts.html",
        {
            "request": request,
            "accounts": accounts
        }
    )
@app.get("/balances", response_class=HTMLResponse)
async def balances(request: Request):
    access_token, access_token_secret = load_tokens()
    if not access_token or not access_token_secret:
        return RedirectResponse("/", status_code=303)
    auth = OAuth1(CONSUMER_KEY, CONSUMER_SECRET, access_token, access_token_secret)
    url = f"{BASE_URL}/v1/accounts/list.json"
    response = requests.get(url, auth=auth)
    if response.status_code != 200:
        return HTMLResponse(f"Error: {response.status_code}<br>{response.text}")
    accounts = response.json().get("AccountListResponse", {}).get("Accounts", {}).get("Account", [])
    if not accounts:
        return HTMLResponse("No accounts found.")

    all_balances = []
    for account in accounts:
        accountIdKey = account.get("accountIdKey")
        instType = account.get("institutionType", "BROKERAGE")
        bal_url = f"{BASE_URL}/v1/accounts/{accountIdKey}/balance?instType={instType}&realTimeNAV=true"
        bal_response = requests.get(bal_url, auth=auth)
        try:
            balance_json = bal_response.json()
            balance = balance_json.get("BalanceResponse", {})
            raw_balance = None
            parsed_balance = {}
        except Exception:
            balance = {}
            raw_balance = bal_response.text
            try:
                parsed_balance = xmltodict.parse(raw_balance)["BalanceResponse"]
            except Exception:
                parsed_balance = {}
        all_balances.append({
            "account": account,
            "balance": balance,
            "raw_balance": raw_balance,
            "parsed_balance": parsed_balance
        })

    return templates.TemplateResponse(
        "balances.html",
        {
            "request": request,
            "all_balances": all_balances
        }
    )
@app.get("/transactions", response_class=HTMLResponse)
async def transactions(request: Request, accountIdKey: str = Query(None)):
    access_token, access_token_secret = load_tokens()
    if not access_token or not access_token_secret:
        return RedirectResponse("/", status_code=303)
    auth = OAuth1(CONSUMER_KEY, CONSUMER_SECRET, access_token, access_token_secret)
    url = f"{BASE_URL}/v1/accounts/list.json"
    response = requests.get(url, auth=auth)
    if response.status_code != 200:
        return HTMLResponse(f"Error: {response.status_code}<br>{response.text}")
    accounts = response.json().get("AccountListResponse", {}).get("Accounts", {}).get("Account", [])
    if not accounts:
        return HTMLResponse("No accounts found.")

    selected_account = None
    transactions = []
    if accountIdKey:
        for account in accounts:
            if account.get("accountIdKey") == accountIdKey:
                selected_account = account
                break
        if selected_account:
            trans_url = f"{BASE_URL}/v1/accounts/{accountIdKey}/transactions"
            trans_response = requests.get(trans_url, auth=auth)
            try:
                transactions_json = trans_response.json()
                transactions = transactions_json.get("TransactionListResponse", {}).get("Transaction", [])
            except Exception:
                transactions = []

    return templates.TemplateResponse(
        "transactions.html",
        {
            "request": request,
            "accounts": accounts,
            "selected_account": selected_account,
            "transactions": transactions,
            "selected_accountIdKey": accountIdKey
        }
    )
@app.get("/place_order", response_class=HTMLResponse)
async def place_order_form(request: Request):
    return templates.TemplateResponse("order.html", {"request": request})

@app.post("/place_order", response_class=HTMLResponse)
async def place_order(request: Request, symbol: str = Form(...), quantity: int = Form(...)):
    # Stub: Implement order logic here
    return HTMLResponse(f"Order placed for {quantity} shares of {symbol} (stub).")

@app.get("/logout")
async def logout():
    if os.path.exists(TOKEN_PATH):
        os.remove(TOKEN_PATH)
    return RedirectResponse("/", status_code=303)