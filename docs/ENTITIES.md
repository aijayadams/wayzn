# Every control, and what it does

For a door that runs our firmware (the ESP32 Add-on or the Board swap). A door as Wayzn made it has [other ones](CLOUD.md).

The settings are kept in the door, so they still apply when Home Assistant is off, and the
[door page](https://aijayadams.github.io/wayzn-afterlife/door/) shows the same ones.

## Everyday

| Name | What it does |
|---|---|
| **Dog Door** (a cover) | Opens and closes the door, and says whether it is open, closed, opening, closing or unknown |
| **Auto open** (switch) | The door opens by itself when it sees a dog. Off on a new door. Turn it on and off from an automation to give the door a schedule. Off also stops automatic closing; opening and closing from Home Assistant still work |
| **Presence** (motion sensor) | On when the door sees a dog that wants out. This is what sets off Auto open |
| **Obstruction** (occupancy sensor) | On when the doorway isn't clear: the door won't close, and a closing door opens again |
| **Fault** (problem sensor) | On when the door has stopped with a fault, with the reason in its `reason` attribute. The door holds itself open and refuses to close. Unknown when the door isn't answering |
| **Clear fault** (button) | Clears the fault. Look at the door first |
| **Arm engaged** (Board swap) | Off from when the arm is swung up off the panel until it is back down and the door's button is pressed. Until then you move the door by hand, its state is unknown, and it ignores dogs and refuses commands |

## Settings

| Name | Range | What it does |
|---|---|---|
| **Open position** | 2.7 to 16.8 in | How far the door opens. A Board swap can go to the door's full travel |
| **Auto close** | on / off | After the door opened for a dog, it closes once the doorway has been clear for the hold time. Only while Auto open is on |
| **Hold open time** | 3 to 600 s | How long the doorway must be clear before it closes by itself |
| **Presence threshold** | 0.5 to 10 | How much warmth means "a dog wants out". Lower notices more |
| **Occupied threshold** | 0.4 to 0.6 | How much warmth in the doorway stops the door from closing. Lower notices more; 0.6 is where a new door starts |
| **Obstruction detection** | on / off | The thermal sensor keeps the door from closing on a dog. **Off leaves only the motor's force limit to stop it** |
| **Find its place after a power cut** (Board swap) | on / off | On, as it comes: when the power is back, the door opens all the way by itself to find its position. It closes again only if Auto open and Auto close are both on, or when told to. Off: it stays still, its state unknown, until you open or close it, somebody presses its button, or a dog wants out while Auto open is on. Even a close opens it all the way first |
| **Only move with the arm sensor working** (Board swap) | on / off | Off, as it comes. On: if the sensor that tells whether the arm is up fails, only the button on the door moves it. Home Assistant can't then, **not even to let a dog in**; you get a notification |

## Finding its ends

The door measures how far the panel slides. You rarely need these.

| Name | What it does |
|---|---|
| **Travel** (sensor) | How far the panel slides, as last measured |
| **Recalibrate** (button) | Measures it again now. The door moves, for about 90 seconds. Refused unless the door is still, the doorway is clear and there is no fault |
| **Relearn doorway background** (button) | Takes the next 2 seconds as the empty doorway. Press it with the doorway clear. The door also does this by itself |
| **Expected travel** | How far the panel should slide: a measurement more than 2 % off is thrown away and tried again, and three failures are a fault. 0 turns the check off. After a good measurement, copy the number from **Travel** |
| **Calibration stall allowance** | When measuring ends with the door pressed hard into its frame, it takes the closed position to be this much further on, so that later closes don't push too hard at the very end |
| **Connection** (sensor) | How Home Assistant talks to the door: "Encrypted (Noise)" or "Not encrypted" |

## The sensor view card

The **Wayzn sensor view** card shows live what the door's thermal sensor sees, in 16 cells. Edit a dashboard, press **Add card** and
choose it.

- **Mute a cell:** an administrator can press a cell, and heat there no longer opens the door or keeps it open. **Mute only cells no
  dog uses:** the door doesn't see a dog there, so only the motor's force limit would stop it closing on one. The card warns about
  cells that noticed a dog ([more](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/DETECTION.md#muted-cells)).
- **The door fills half of the view?** Press **Put all 16 cells on the other half**. The cells get finer, and the half with the door is
  ignored.
- **The DOOR bar is on the wrong side?** The grid is drawn as seen from inside, facing the door. Add `door_side: right` to the card's
  YAML.
- **More than one door?** Add `entry_id:` to the card's YAML.

If the card isn't in the list after an update, reload the browser page.

## Matter (Board swap)

Go to **Settings → Devices & services → Wayzn → Configure → Show the Matter pairing code**. It shows the door's own code and QR code,
whether pairing is open, and how many Matter apps the door is paired with.

- **Open pairing for 15 minutes** lets another app add the door. Tick it and submit.
- **Forget every Matter pairing** is for when pairing gets stuck. Every Matter app then has to add the door again. It needs door
  firmware 2026.12.28.1 or later.

The ESP32 Add-on has no Matter radio, and the page says so.

## When Home Assistant can't be sure

Home Assistant asks the door every second. If the door doesn't answer, or its answer is old, the state is **unknown**, never a guess.
You can still send open and close, and an open is tried again if the network fails.

You get a notification when the door doesn't do what it was told, can't be reached, has a fault (including opening and closing over and
over), has lost its position, or has a thermal sensor that isn't working.

## Older door firmware

- **It can't hand over its key:** type the `api_token` from its `secrets.ini` in the token box.
- **Everything is encrypted** with door firmware newer than 2026.12.23, and once a door has talked encrypted, Home Assistant never
  talks to it any other way. A door set up before that still takes its old key unencrypted from others: choose **Replace the door key
  with a new one** once, and it takes only encrypted requests.
