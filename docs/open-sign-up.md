# A mailbox server anyone may join

Normally a mailbox server is one person's. With **open sign-up**, anyone who
has its link can use it, each with a room of their own. selfchat runs one
like this for people who don't have a server. You can run one too, for a
club or your family.

Use a server of its own for this, not the one that holds your own messages:
once sign-up is open, nobody's app can change the server's settings, yours
included.

## Turn it on

Put this in the `.env` file next to `docker-compose.yml`:

```sh
SELFCHAT_OPEN_SIGN_UP=true
SELFCHAT_ROOM_MB=500      # what one person may keep, all together
SELFCHAT_MAX_PEOPLE=1000  # how many may join
```

Then:

```sh
docker compose up -d
docker compose exec selfchat selfchat-server address
```

`address` shows the server's link. It doesn't run out and works for
everyone, so share it only with people who may join. In the app it goes in
**Settings › Mailbox › Add a mailbox server › Pairing link**.

Plan for the disk: the most it can hold is the room times the number of
people, so 1000 people with 500 MB each is 500 GB. Keep the storage key
(`selfchat-key`) safe and don't lose it: without it, nobody's messages can
be opened, and the link changes.

## What people can keep

| | |
| --- | --- |
| Everything together | `SELFCHAT_ROOM_MB`, 500 MB unless you change it |
| Messages and files | Until all their devices have them, or 30 days at most |
| Backups | The newest one |
| Devices | 32 each |

Someone none of whose devices has been in touch for 90 days is forgotten,
with everything kept for them.

## What you can and can't see

You can't read messages, files or backups: they're encrypted on people's
devices. The server does know each person's public key, when their devices
were last in touch, how much room they use, and while a device is connected,
its internet address. It doesn't log any of these.

## Against bots

To join, an app first solves a puzzle that takes a second or so. One costs a
person nothing; thousands cost a bot real computing time. The limit on people
and on each one's room keeps the disk from filling whatever happens. With
`selfchat-server status` you see how many have joined.
