# Register a list of KeyGens for the month

Catalog job **`register-keygen-month`** (default **disabled**). It stays in the repository until an operator adds it. Skill **`keygen-month-register`** is not loaded at chat startup (`initialLoad: false`).

At **00:00 UTC on the 1st** of each month, register **each existing KeyGen** in `keyGenMonth.keyGenIds` for that UTC month. One KeyGen at a time, one sign request each. The same catalog job is not added twice.

- **veCTM:** if a veCTM is already attached for that KeyGen's **groupId**, register or sync with no approve and no fee. Also register every other secp256k1 KeyGen `list_key_gen_requests` returns for that same GroupId. This job does not attach or buy a veCTM.
- **Paid:** otherwise approve and pull the shortfall. Default token is the current fee token (**USDC** today; the live monthly fee is on `get_mpa_wallet_status`, currently about **45**). Set `paymentToken: ctm` to pay an already-registered month in **CTM**. The first on-chain `register` still uses the fee token when the month is not waived. One `paymentToken` covers the whole list.

## Setup

1. The KeyGens must already exist. Claim node withdraw authority once in chat if it is not claimed. This job will not claim it.
2. Add **`register-keygen-month`** from the repository catalog (Cron tab **Available from repository**, or `POST /addCronJobFromCatalog`). It is added **disabled**.
3. Edit the job message. Replace the `keyGenIds` placeholder with one id per line. Leave `paymentToken: fee` for USDC, or set `ctm`. Set `executorKeyGenId` only when a listed KeyGen is not the withdraw-authority secp256k1 KeyGen. That same executor is used for every id.
4. The executor needs the payment token (unless that KeyGen's group veCTM or a node trial waives the month) and Linea ETH for gas.
5. **Run now** once, read the summary, then enable the job.
6. If this node is down for more than an hour after 00:00 UTC on the 1st, the scheduler does not backfill that month. **Run now** after it is back.

Load skills **`scheduled-automation`** and **`keygen-month-register`**. The job may agree, Get Sig (`feeSpeedTier` normal), and broadcast **only** the month-registration request for each listed id. It does not broadcast other sign requests. If peers still have to agree, it records that `requestId` and moves to the next id. Enable **`auto-sign-and-broadcast`** on the originator if those requests should finish after this run.

`telegramNotify` is on. The host DMs the final summary. Do not call `send_telegram_message`. Telegram is optional; a missing bot does not fail the registration.
