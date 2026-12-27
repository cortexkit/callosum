# What Connected Devices asks in the system's verification window.
accept_new_account_key = Accept the new signing key of your CortexKit account on this computer? Say yes only if CortexKit support asked you to. Otherwise somebody may be pretending to be the account service.
allow_alfonso_to_answer_approvals = Let Alfonso on this computer answer approvals from "{ $target }"?
allow_device_actions = Let "{ $device }" { $availability ->
    [future_unlisted] use these actions here when they become available
    [future_listed] use these actions here when they become available: { $actions }{ $has_more ->
        [yes] { " " }and { $more } more
       *[no] { "" }
    }
   *[available] do this again here: { $actions }{ $has_more ->
        [yes] { " " }and { $more } more
       *[no] { "" }
    }
    }?
allow_device_sign_ins_and_keys = Allow { $identity ->
    [named] "{ $device }" ({ $key })
   *[key_only] the device with key { $key }
    } to use sign-ins and keys here?
allow_named_computer_to_add_devices = May "{ $target }" ({ $key }) add new { $kinds ->
    [all] phones, desktops and computers
    [phones_and_desktops] phones and desktops
    [phones_and_computers] phones and computers
    [desktops_and_computers] desktops and computers
    [phones] phones
    [desktops] desktops
   *[computers] computers
    } to this computer? { $kinds ->
    [all] Phones and desktops can then confirm things here, and computers share like ones you pair by hand.
    [phones_and_computers] Phones can then confirm things here, and computers share like ones you pair by hand.
    [desktops_and_computers] Desktops can then confirm things here, and computers share like ones you pair by hand.
    [computers] Computers then share like ones you pair by hand.
   *[phones] They can then confirm things here.
    }
allow_sharing_switch = Allow "{ $target }" ({ $key }) on this computer: { $switch } ({ $count } { $count ->
        [one] operation
       *[other] operations
    })?
allow_unnamed_computer_to_add_devices = May the computer with key { $key } { $devices ->
    [none] add other computers here?{ $computers ->
        [yes] { " " }They share like one you pair by hand.
       *[no] { "" }
    }
   *[phones_and_desktops] confirm new { $devices ->
        [phones] phones
        [desktops] desktops
       *[phones_and_desktops] phones and desktops
    } for this computer? They can then confirm things here.{ $computers ->
        [yes] { " " }And add other computers? They share like one you pair by hand.
       *[no] { "" }
    }
    }
choose_computer_hub = { $choice ->
    [set] Make "{ $target }" the hub for all your computers?
   *[clear] Stop using a hub for your computers?
    }
confirm_pairing_with_other_computer = Pair "{ $device }" ({ $platform ->
    [ios] ios
    [android] android
    [macos] macos
    [windows] windows
    [linux] linux
   *[unknown] unknown platform
    }, key { $key }) with "{ $target }"? Only if it shows { $digits }. It gets { $class ->
    [phone] standard phone access there. To use sign-ins and keys, it needs a confirmation there.
   *[app] standard desktop app access there. To use sign-ins and keys, it may need a confirmation there.
    }
give_device_more_operations = Give "{ $device }" access to { $count } more { $count ->
    [one] operation
   *[other] operations
    }?
give_future_devices_more_operations = Give { $class ->
    [phone] phones
   *[app] desktop apps
    } that another computer adds { $count } more { $count ->
    [one] operation
   *[other] operations
    } with the "{ $group }" group?
give_group_operation = Give the "{ $group }" group { $grant ->
    [share_sheet] 1 more share-sheet operation
   *[operation] 1 more operation
    } (used by { $used_by ->
    [future] devices that another computer adds
   *[current] { $devices }{ $has_more ->
        [yes] { " " }and { $more } more
       *[no] { "" }
    }{ $used_by ->
        [current_and_future] { " " }and devices that another computer adds
       *[current] { "" }
    }
    })?
introduce_two_computers = Pair "{ $left }" and "{ $right }" with each other? This computer then vouches for each of them. They share like computers you pair by hand.
join_computer_to_account = Let the computer "{ $device }" ({ $platform }) join your account and connect to your other devices?
join_device_to_account = Let "{ $device }" ({ $platform }) join your account?
keep_account_device = { $request ->
    [sign_in] Leave the sign-in of "{ $device }" ({ $platform }) as it is? Somebody asked to replace it.
   *[membership] Keep "{ $device }" ({ $platform }) in your account? Somebody asked to remove it.
    }
keep_replaced_computer = Keep this computer as a new one? The Fonsos and sign-ins that { $identity ->
    [named] { $target }
   *[unnamed] your other computer
    } took over stay there.
pair_computer = { $access ->
    [add_devices] Pair this computer with "{ $target }" (key { $key })? It may then add your phones and Alfonso, to use sign-ins and keys and confirm things here.
    [add_devices_and_computers] Pair with "{ $target }" (key { $key })? It may then add computers that share like it, and phones and Alfonso to use sign-ins and keys and confirm things here.
    [add_computers] Pair this computer with "{ $target }" (key { $key })? It may then add other computers here. They share like one you pair by hand.
    [alfonso_and_add_computers] Pair this computer and Alfonso with "{ $target }" (key { $key })? Alfonso can use it{ $answers ->
        [yes] { " " }and answer its confirmations
       *[no] { "" }
    }. It may add other computers here that share like it.
    [alfonso] Pair this computer and Alfonso with "{ $target }" (key { $key })? Alfonso can then use it{ $answers ->
        [yes] { " " }and answer its confirmations
       *[no] { "" }
    }.
   *[pair_only] Pair this computer with "{ $target }" (key { $key })?
    } { $introduces ->
    [some] { $others ->
        [one] It's then also paired with your other computer.
       *[other] It's then also paired with your { $others } other computers.
    }{ " " }
   *[none] { "" }
    }{ $access ->
    [pair_only] Only if both computers show the code { $digits }.
    [alfonso] Only if both computers show the code { $digits }.
   *[add_devices] Only if both show { $digits }.
    }
pair_device_with_computers = Give { $class ->
    [phone] phone
   *[app] desktop app
    } "{ $device }" (key { $key }) standard access to{ $targets ->
    [none] { " " }no computers? None is available right now.
   *[listed] : { $computers }? { $class ->
        [phone] Each still has to confirm sign-ins and keys.
       *[app] Each may still have to confirm sign-ins and keys.
    }
    }
pair_introduced_computer = Pair { $here ->
    [named] "{ $local_computer }"
   *[this_computer] this computer
    } with "{ $target }" ({ $key })? "{ $introducer }" vouches for it. It shares like a computer you pair by hand.
pair_qr_device = Pair "{ $device }" (key { $key }) as { $class ->
    [app] an app
    [sim] a simulated phone
   *[phone] a phone
    } { $access ->
    [group] with "{ $group }" access
    [none] with no operations shared
   *[declared] with the actions its modules declare
    }{ $proof ->
    [verified] { " " }(release build verified)
    [waiting] { " " }(it can't approve until Google's key list is loaded)
    [unlocked] { " " }(bootloader unlocked, so it can't approve)
    [no_hardware] { " " }(no secure hardware, so it can't approve)
    [other_app] { " " }(not our app, so it can't approve)
    [withdrawn] { " " }(its key was withdrawn, so it can't approve)
    [not_proven] { " " }(the app isn't proven, so it can't approve)
   *[none] { "" }
    }?{ $approves ->
    [yes] { " " }It can then use sign-ins and keys and confirm things here.
   *[no] { "" }
    }
record_phone_release_build = Record { $verification ->
    [waiting] a release build
   *[verified] a verified release build
    } for "{ $phone }" (key { $key })? { $verification ->
    [waiting] It can use sign-ins and keys and confirm things here once Google's list of withdrawn keys is loaded.
   *[verified] It can then use sign-ins and keys and confirm things here.
    }
remove_account_device = Remove "{ $device }" ({ $platform }) from your account?
restore_device_access = Give "{ $device }" back everything that was switched off here{ $shows_count ->
    [yes] { " " }({ $count } { $count ->
        [one] action
       *[other] actions
    })
   *[no] { "" }
    }?
review_pair_device_with_computers = Give { $class ->
    [phone] phone
   *[app] desktop app
    } "{ $device }" (key { $key }) standard access to { $count } computers? { $class ->
    [phone] Each still has to confirm sign-ins and keys.
   *[app] Each may still have to confirm sign-ins and keys.
    }
set_device_class = Set "{ $device }" as { $class ->
    [phone] a phone
    [sim] a simulated phone
    [app] an app
   *[computer] a computer
    }?
set_local_approval_key = { $change ->
    [replace] Replace the approval key Alfonso uses to approve requests from this computer?
   *[register] Let Alfonso use this key to approve requests from this computer?
    }
use_shared_permissions_before_sync = Use the permissions for all your computers here again? What you took away on another computer meanwhile would be allowed here again until that computer is on.
