<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/aijayadams/wayzn-afterlife/main/docs/images/logo-dark.svg"><img src="https://raw.githubusercontent.com/aijayadams/wayzn-afterlife/main/docs/images/logo.svg" height="150" alt="Wayzn Afterlife logo: a sliding dog door with a gold paw print and a halo above it"></picture></p>

# Wayzn for Home Assistant

Open, close and automate a Wayzn sliding dog door from [Home Assistant](https://www.home-assistant.io). This is the Home Assistant
half of **[Wayzn Afterlife](https://github.com/aijayadams/wayzn-afterlife)**, which gives the door a brain of its own, so it keeps
working after Wayzn's cloud shuts down in March 2027.

- **It runs in your house.** Home Assistant talks straight to the door over your own network, encrypted. No cloud, no account.
- **The door decides for itself** when to open for a dog. That keeps working when Home Assistant is off.
- **It doesn't guess.** If the door stops answering, its state is "unknown", and you can still tell it to open.

**[Set up a door](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/PAIRING.md)** ·
**[Every control](docs/ENTITIES.md)** ·
**[See the project](https://aijayadams.github.io/wayzn-afterlife/)** ·
**[Discord](https://discord.gg/PcHCGrkvbK)** ·
**[Report a bug](https://github.com/aijayadams/wayzn/issues)**

## Which door do you have?

| Your door | Use | After March 2027 |
|---|---|---|
| **ESP32 Add-on or Board swap:** it runs our firmware | Local mode, on this page | Keeps working |
| **As Wayzn made it** | [Cloud mode](docs/CLOUD.md), with your Wayzn account | Stops working, like Wayzn's own app |

Still as Wayzn made it? [See the two ways to keep it going](https://github.com/aijayadams/wayzn-afterlife#two-ways-to-do-it).

## Install

You need Home Assistant 2024.11 or later. This isn't built into Home Assistant, so you add it once.

**With [HACS](https://hacs.xyz)** (easiest, and it tells you about updates):

1. Open **HACS**, press **⋮** at the top right and choose **Custom repositories**.
2. Paste `https://github.com/aijayadams/wayzn`, set the type to **Integration**, and press **Add**.
3. Search HACS for **Wayzn**, open it and press **Download**.
4. Restart Home Assistant.

**Or by hand:** copy `custom_components/wayzn` from this repo into the `custom_components` folder of your Home Assistant
configuration, and restart.

## Add your door

First put the door on your Wi-Fi ([how](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/PAIRING.md#step-1-put-it-on-your-wi-fi)).

1. Go to **Settings → Devices & services**. The door shows up under **Discovered**.
2. Press **Add**, then **Submit**. Leave the token box empty: a new door gives Home Assistant its key.

**Already set up somewhere else?** Hold the door's setup button for 5 seconds, then press **Submit** within 2 minutes. On a Board
swap that's the button on the door. On an ESP32 Add-on it's the BOOT button on the ESP32, inside the case. The door makes a new
key, so anything else that used the old one needs the new one. If you know the door's key, type it in instead.

**Not listed?** Press **Add integration**, pick **Wayzn**, choose **Local (wayzn-brain on the door)** and type the door's
address: `wayzn-esp.local` (ESP32 Add-on) or `wayzn-control.local` (Board swap).

A new Board swap also has to [learn your door](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/PAIRING.md#step-3-teach-it-your-door-board-swap)
before it moves. You do that on the door page, not in Home Assistant.

## What you get

<img src="https://raw.githubusercontent.com/aijayadams/wayzn/main/docs/images/controls.png" width="300" align="right" alt="The door in Home Assistant: open and close, Auto open and Clear fault; whether there's a fault, an obstruction or a dog; and settings such as Hold open time and Open position">

- **Open and close,** and whether the door is open, closed or moving.
- **Auto open:** the door opens when it sees a dog. It is off on a new door. Turn it on and off from an automation to give the door a schedule.
- **Auto close:** it closes again once the doorway has been clear for a while. You choose how long.
- **Presence and Obstruction:** a dog wants out, and something is in the doorway.
- **How far it opens,** and how easily it notices a dog.
- **A notification** when the door needs you: it has stopped with a fault, it didn't do what it was told, its sensor isn't working,
  or it can't be reached.
- **Arm engaged** and two safety choices, on a Board swap.

[Every control, and what it does](docs/ENTITIES.md)

<br clear="right">

### See what the door sees

The **Wayzn sensor view** card shows the heat the door's sensor sees, live. Edit a dashboard, press **Add card** and choose it. If
the door keeps noticing something that isn't a dog, press that cell to mute it.
[More about the card](docs/ENTITIES.md#the-sensor-view-card)

### Apple Home and other Matter apps

Matter is a standard that lets one device work with several smart home apps. A Board swap has it. To add the door to another app,
open the door's **Configure** menu and choose **Show the Matter pairing code**. [More about Matter](docs/ENTITIES.md#matter-board-swap)

## The door's key

The key is a long password only you have. It opens the door and updates its firmware, so keep it private. Home Assistant got it from
the door and keeps it for you. To see it, go to **Settings → Devices & services → Wayzn → Configure**:

- **Show the door key,** to use it on the [door page](https://aijayadams.github.io/wayzn-afterlife/door/) too.
- **Replace the door key with a new one,** if somebody else may have it. The old key stops working everywhere.
- **Type in the door key,** if it was changed somewhere else.

[How the encryption works](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/ENCRYPTION.md)

## Something's wrong

| What you see | What to do |
|---|---|
| **The door's state is unknown** | Home Assistant can't reach it, or the door has lost its place. Opening still works if the door can hear it |
| **Home Assistant asks you to reconnect the door** | The door has a new key, for example after a factory reset. Leave the token empty and submit. If the door wasn't reset, hold its setup button for 5 seconds first |
| **Fault is on** | The door stopped and holds itself open. Look at the door first, then press **Clear fault** |
| **It opens for no reason, or won't close** | Look at the **Wayzn sensor view** card to see what it's noticing |
| **The sensor view card isn't in the list** | Reload the browser page |

For anything else, see [Finding out what's wrong](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/DEBUGGING.md) or ask on
[Discord](https://discord.gg/PcHCGrkvbK).

## Documentation

| About | Pages |
|---|---|
| **Your door** | [Every control](docs/ENTITIES.md) · [Setup guide](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/PAIRING.md) · [Dog detection](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/DETECTION.md) |
| **Wayzn's cloud, until March 2027** | [Cloud mode](docs/CLOUD.md) · [Command line](docs/CLI.md) · [Its protocol](docs/PROTOCOL.md) |
| **Changing the code** | [Principles and tests](AGENTS.md) · [The door's API](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/API.md) |

## Licence

[MIT](LICENSE): use it, change it, build on it. An independent project, not made by or connected with Wayzn.
