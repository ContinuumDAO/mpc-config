---
name: keygen-month-register
description: Register each existing KeyGen in a list for the current UTC month, one at a time. Paid path approves and pulls the fee token (USDC by default, currently about 45) or CTM. A veCTM already attached to that KeyGen's groupId waives the fee. Catalog cron register-keygen-month. Not loaded at chat startup.
---

# Register a list of KeyGens for the month

Load for catalog cron **`register-keygen-month`**, or when the operator asks to register **existing KeyGens** for the current UTC month. The cron ships **disabled** in the repository. This skill is **`initialLoad: false`**.

Do **not** create a KeyGen. Do **not** attach, buy, detach, or shop for veCTM. Do **not** call `ctm_continuum_dao_marketplace_fee_alternative`. Do **not** claim withdraw authority, unregister, withdraw credit, or buy overage.

In agent chat, Continuum tools are **`continuum__<name>`**. Activate **`keygen_billing`**, **`mpc_read`**, **`mpc_agree`**, and **`mpc_execute`** before tools from those groups. `get_mpa_wallet_status` and `create_mpa_sync_billing_multi_sign_request` are already pinned.

## Frozen config

The cron message holds one shared payment and a list of existing ids:

```yaml
keyGenMonth:
  paymentToken: fee   # fee | ctm, one token for the whole list
  keyGenIds:
    - <existing KeyGen id>
    - <another existing KeyGen id>
  # executorKeyGenId: <authority secp256k1 id, when a listed KeyGen is not the withdraw authority>
```

| `paymentToken` | Meaning |
|----------------|---------|
| **`fee`** (default) | Current **FEE_TOKEN**. That token is **USDC** today. |
| **`ctm`** | Pay an **already registered** month in **CTM** (`depositCtm`). |

Read the live amount from **`get_mpa_wallet_status`** (`monthlyFee`, `feeTokenSymbol`, `requiredMinimumTopUpWei` or `requiredMinimumTopUpCtmWei`). Do **not** hardcode 45. Forty-five is only the current typical monthly fee.

`executorKeyGenId` is optional. Pass the same id on every create call only when the YAML sets it. The executor must be the claimed node withdraw authority.

## Walk the list

Drop blank and duplicate ids. Walk what remains **in order**. Finish or record one KeyGen before starting the next. Do not run them in parallel. They share the withdraw-authority nonce.

A veCTM waiver is per **GroupId**. When a listed id has **`qualifiesForVeCtmWaiver` true**, append every other **secp256k1** KeyGen in that same GroupId before you finish the list. Activate **`keygen`** and call **`continuum__list_key_gen_requests`** with `filter: success`. Match `GroupId` and `KeyType`. Append only ids that call returns. Do not append KeyGens from a group that is not veCTM-waived, and do not invent ids. Those siblings share the waiver: sync with no approve and no deposit.

For each `keyGenId`:

1. **`continuum__get_mpa_wallet_status`**. On error, record it and continue.
2. **`fundedForCurrentMonth` true** — record "already registered" and continue.
3. **Not registered** — **`continuum__register_key_gen_on_linea`**. The tool sends this KeyGen's **groupId**. A veCTM already attached for that group (or an unused node trial) makes the tool **omit** the approve. Otherwise it approves the fee token for the monthly fee and `register` pulls that shortfall. The first on-chain register does **not** pay in CTM. If `paymentToken` is `ctm`, say that in the summary for this id.
4. **Registered, month inactive** — **`continuum__create_mpa_sync_billing_multi_sign_request`** with `paymentToken` from the YAML (`fee` if omitted).
   - **`monthActivationWaived`** or **`qualifiesForVeCtmWaiver`**: the tool syncs with **no** approve and **no** deposit. That waiver is the veCTM bound to this KeyGen's **groupId**. Sibling KeyGens in the group share it. An empty groupId cannot be waived. **`qualifiesForNodeTrial`** also waives.
   - Otherwise the tool approves the chosen token and deposits only the shortfall, then `syncBilling`.
5. If `paymentToken` is `ctm` and `ctmPaymentsPaused` is true, record that and continue. Do not switch to USDC.

Pass `useCustomGas: false` and purpose **`Register KeyGen <keyGenId> for the current UTC month`**. **One request per id.** If a live or pending request already has that purpose and is not executed, continue that `requestId`. Do not create a second one for the same id.

If create fails because withdraw authority is not claimed, or the executor is short of Linea gas, **stop the list**. Later ids will hit the same wall. Do not call `claim_node_withdraw_authority`. Any other create error: record it and continue.

## Finish that request, then the next id

This job authorizes agree, Get Sig, and broadcast **only for these month-registration requests**.

- **`continuum__sign_request_agree`** on this node when `localAgreementPending` is true. `accept: true`. Thoughts: `KeyGen month registered automatically at <ISO 8601 UTC>.`
- **`useCustomGas: false`**. Get Sig **`feeSpeedTier: "normal"`**. No custom gas question.
- Trigger and broadcast **only if this node originated the request** and it is ready in this run. Then **`continuum__trigger_sign_result`** and **`continuum__broadcast_sign_result`**.
- If peers still have to agree, record the `requestId` and **continue to the next id**. Do not poll.
- Do not agree, trigger, or broadcast any other request.

## Summary

End with one operator summary that covers **every** id: waived (veCTM group or trial) or paid, token and live amount, `requestId`, and whether it was broadcast, is waiting on peers, was already registered, or failed.
