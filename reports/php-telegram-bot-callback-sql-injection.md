---
title: SQL injection via unbound callback_query message IDs
summary: Anyone who can reach the bot's webhook can post a forged update that runs their own SQL, so they can read or change anything in the bot's database.
ghsa: GHSA-8h9r-j624-v4jx
repo: php-telegram-bot/core
severity: high
cwes: [CWE-89]
ecosystem: packagist
packages:
  - { name: longman/telegram-bot, affected: '<= 0.84.0', patched: 0.85.0 }
fixes:
  - https://github.com/php-telegram-bot/core/pull/1512
credits:
  - { login: NotAFlightRisk, role: reporter }
  - { login: akalongman, role: remediation_developer }
timeline:
  - { date: 2026-11-18, event: reported }
  - { date: 2026-11-24, event: patched }
  - { date: 2026-11-24, event: released, note: 0.85.0 }
  - { date: 2026-11-24, event: published }
links:
  - { label: 0.85.0 release notes, url: 'https://github.com/php-telegram-bot/core/releases/tag/0.85.0' }
---

## Summary

`DB::insertCallbackQueryRequest()` runs a `SELECT` with the message id and chat id concatenated straight into the SQL string instead of bound, and both values come from the incoming update's `callback_query.message.message_id` and `callback_query.message.chat.id`. The entity accessors return the decoded JSON as-is with no integer cast, so a client that can POST an update to the bot's webhook controls those two positions in the query. It runs on every update before any command, so no bot command and no account is needed.

## Details

In `src/DB.php`, when a callback query carries a message:

```php
$is_message = self::$pdo->query('
    SELECT *
    FROM `' . TB_MESSAGE . '`
    WHERE `id` = ' . $message_id . '
      AND `chat_id` = ' . $chat_id . '
    LIMIT 1
')->rowCount();
```

`$message_id = $message->getMessageId()` and `$chat_id = $message->getChat()->getId()`. Those getters are the magic `__call` accessors in `src/Entities/Entity.php`, which return `getProperty()` (`$this->$name ?? null`) with no cast, so a JSON string is handed back unchanged. Every other query in `DB.php` binds its values, so this one `SELECT` is the exception.

The route from the network is `Telegram::handle()` -> `json_decode(request body)` -> `new Update(...)` -> `processUpdate()` -> `DB::insertRequest()` -> `insertCallbackQueryRequest()`. `handle()` does not authenticate the request: the `secret_token` that `setWebhook()` can register is never checked against the `X-Telegram-Bot-Api-Secret-Token` header, and the documented setup serves the webhook from an ordinary URL with no secret. Genuine Telegram traffic always sends integer ids, so the exposure is a forged request to the webhook.

## Proof of concept

Installed the published `longman/telegram-bot` `0.84.0` against a MySQL database loaded with the shipped `structure.sql`, then fed it one forged callback query:

```php
$update = [
    'update_id'      => 1,
    'callback_query' => [
        'id'      => '1',
        'from'    => ['id' => 42, 'is_bot' => false, 'first_name' => 'a'],
        'message' => [
            'message_id' => '0 OR SLEEP(3)',          // injected
            'date'       => 1700000000,
            'chat'       => ['id' => 1, 'type' => 'private'],
            'from'       => ['id' => 7, 'is_bot' => true, 'first_name' => 'b'],
        ],
        'chat_instance' => 'ci',
        'data'          => 'x',
    ],
];

DB::insertRequest(new Update($update, 'poc_bot'));
```

The query reaching MySQL is `... WHERE id = 0 OR SLEEP(3) AND chat_id = 1 LIMIT 1`. A benign integer id returned in 0.06s; the injected value took 4.10s, so the id is executed as SQL. The same position takes `UNION`/sub-select payloads for reading other tables.

## Impact

A client that can reach the webhook can read or change any data in the bot's database (stored users, chats, messages, conversation state) through a blind or UNION-based injection, with no command and no account. Binding `$message_id` and `$chat_id` like the rest of the file closes it.

## Patches

Fixed in 0.85.0, which binds both values. 0.85.0 also adds `Telegram::setWebhookSecretToken()`: with the same token set in the script that calls `setWebhook()` and in the webhook script, `handle()` refuses every request that does not carry Telegram's `X-Telegram-Bot-Api-Secret-Token` header, so a forged update never reaches the bot. See "Securing the webhook" in the README.

## Workarounds

On 0.84.0 and earlier, pass a `secret_token` to `setWebhook()`, and in the webhook script refuse the request before calling `handle()` unless `hash_equals($token, $_SERVER['HTTP_X_TELEGRAM_BOT_API_SECRET_TOKEN'] ?? '')` holds. Bots that poll with getUpdates, or do not enable MySQL, are not affected.
