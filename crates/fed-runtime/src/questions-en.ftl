# What Connected Devices asks in the system's verification window.
show_add_computer_code = Show the code for adding this computer to an account?
leave_account_keeps_keys = Take "{ $target }" out of your account? Its pairings and shared sign-ins end. Saved keys stay on it.{ $main ->
    [yes] { " " }It's the main computer of your others.
   *[no] { "" }
    }{ $last_approver ->
    [yes] { " " }Afterwards, no device can approve a new one.
   *[no] { "" }
    }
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
    [named] "{ $device }" (key { $key })
   *[key_only] the device with key { $key }
    } to use sign-ins and keys here?
allow_named_computer_to_add_devices = May "{ $target }" (key { $key }) add new { $kinds ->
    [all] phones, desktop apps and computers
    [phones_and_desktops] phones and desktop apps
    [phones_and_computers] phones and computers
    [desktops_and_computers] desktop apps and computers
    [phones] phones
    [desktops] desktop apps
   *[computers] computers
    } to this computer? { $kinds ->
    [all] Phones and desktop apps can then confirm things here, and computers share like ones you pair by hand.
    [phones_and_computers] Phones can then confirm things here, and computers share like ones you pair by hand.
    [desktops_and_computers] Desktop apps can then confirm things here, and computers share like ones you pair by hand.
    [computers] Computers then share like ones you pair by hand.
   *[phones] They can then confirm things here.
    }
allow_sharing_switch = Allow "{ $target }" (key { $key }) on this computer: { $switch } ({ $count } { $count ->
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
        [desktops] desktop apps
       *[phones_and_desktops] phones and desktop apps
    } { $computers ->
        [yes] here? They can then confirm here. May it also add other computers? They share like one you pair by hand. One yes allows both.
       *[no] for this computer? They can then confirm things here.
    }
    }
cancel_join_and_go_on_alone = { $choice ->
    [named] Call off syncing with "{ $target }"? This computer goes on alone with what it last had. Permissions for all your computers stop here until you confirm them again.
   *[unnamed] Call off syncing with the other computer? This computer goes on alone with what it last had. Permissions for all your computers stop here until you confirm them again.
    }
start_own_main_computer = Make this computer its own main computer? It goes on alone with what it has. Permissions for all your computers stop here until you confirm them again.
choose_computer_hub = { $choice ->
    [set] Make "{ $target }" the main computer for all your computers?
    [rejoin] Keep this computer in sync with "{ $target }" from now on? Your other computers don't change.
    [rejoin_unnamed] Keep this computer in sync with the other computer from now on? Your other computers don't change.
    [leave] Don't sync this computer with "{ $target }" after all? It goes on with what it had before. Your other computers don't change.
    [leave_unnamed] Don't sync this computer with the other computer after all? It goes on with what it had before. Your other computers don't change.
   *[clear] Go on without a main computer? Your computers then don't stay in sync.
    }
confirm_pairing_with_other_computer = Pair "{ $device }" ({ $platform ->
    [ios] iOS
    [android] Android
    [macos] macOS
    [windows] Windows
    [linux] Linux
   *[unknown] unknown system
    }, key { $key }) with "{ $target }"? Only if "{ $device }" shows { $digits }. It gets { $class ->
    [phone] standard phone access. Sign-ins and keys need a confirmation there.
   *[app] standard desktop app access. Sign-ins and keys may need a confirmation there.
    }
give_device_more_operations = Give "{ $device }" access to { $count } more { $count ->
    [one] operation
   *[other] operations
    }?
give_future_devices_more_operations = Give { $count } more { $count ->
    [one] operation
   *[other] operations
    } to { $class ->
    [phone] phones
   *[app] desktop apps
    } that another computer adds, with the "{ $group }" group?
give_group_operation = Give the "{ $group }" group { $grant ->
    [share_sheet] 1 more share-sheet operation
   *[operation] 1 more operation
    }: { $operation }? Used by { $used_by ->
    [future] devices that another computer adds
   *[current] { $devices }{ $has_more ->
        [yes] { " " }and { $more } more
       *[no] { "" }
    }{ $used_by ->
        [current_and_future] { " " }and devices that another computer adds
       *[current] { "" }
    }
    }.
introduce_two_computers = Pair "{ $left }" and "{ $right }" with each other? This computer then vouches for each of them. They share like computers you pair by hand.
# Kept for published samples and older senders.
add_computer_to_account = Add "{ $name }"? It can use your sign-ins and keys, and works with this computer{ $scope ->
        [more] { $others ->
            [one] { " " }and one other
           *[other] { " " }and { $others } others
        }
       *[this_only] { "" }
    }.{ $network ->
        [other] { " " }It isn't on your network, so it has to wait ten minutes.
       *[same] { "" }
    }{ $replacement ->
        [yes] { " " }It replaces "{ $replaces }".
       *[no] { "" }
    }
add_computer_that_may_add = Add "{ $name }"? It can use your sign-ins and keys, and works with this computer{ $scope ->
        [more] { $others ->
            [one] { " " }and one other
           *[other] { " " }and { $others } others
        }
       *[this_only] { "" }
    }. It may add others later.{ $network ->
        [other] { " " }It's on another network and waits ten minutes.
       *[same] { "" }
    }{ $replacement ->
        [yes] { " " }It replaces "{ $replaces }".
       *[no] { "" }
    }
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
    }. "{ $target }" may add computers here sharing like it.
    [alfonso] Pair this computer and Alfonso with "{ $target }" (key { $key })? Alfonso can then use it{ $answers ->
        [yes] { " " }and answer its confirmations
       *[no] { "" }
    }.
   *[pair_only] Pair this computer with "{ $target }" (key { $key })?
    } { $introduces ->
    [some] { $others ->
        [one] "{ $target }" is then also paired with your other computer.
       *[other] "{ $target }" is then also paired with your { $others } other computers.
    }{ " " }
   *[none] { "" }
    }{ $access ->
    [pair_only] Only if both computers show the code { $digits }.
    [alfonso] Only if both computers show the code { $digits }.
   *[add_devices] Only if both show { $digits }.
    }
pair_computer_replacing = { $access ->
    [add_devices] Pair this computer with "{ $target }" (key { $key }) instead of "{ $old }"? It may then add your phones and Alfonso, to use sign-ins and keys and confirm things here.
    [add_computers] Pair this computer with "{ $target }" (key { $key }) and end the pairing with "{ $old }"? It may then add other computers here. They share like one you pair by hand.
    [alfonso] Pair this computer and Alfonso with "{ $target }" (key { $key }) instead of "{ $old }"? Alfonso can then use it{ $answers ->
        [yes] { " " }and answer its confirmations
       *[no] { "" }
    }.
   *[pair_only] Pair this computer with "{ $target }" (key { $key }) and end the pairing with "{ $old }"?
    } { $introduces ->
    [some] { $others ->
        [one] "{ $target }" is then also paired with your other computer.
       *[other] "{ $target }" is then also paired with your { $others } other computers.
    }{ " " }
   *[none] { "" }
    }{ $access ->
    [pair_only] Only if both computers show the code { $digits }.
    [alfonso] Only if both computers show the code { $digits }.
   *[add_devices] Only if both show { $digits }.
    }
pair_computer_replacing_and_add_devices_and_computers = Pair with "{ $target }" (key { $key }) instead of "{ $old }"? It may add computers sharing like it, and phones and Alfonso to use sign-ins and keys and confirm here. Only if both show { $digits }.
pair_computer_replacing_with_alfonso_and_add_computers = Pair with "{ $target }" (key { $key }) instead of "{ $old }"? Alfonso can use it{ $answers ->
    [yes] { " " }and answer its confirmations
   *[no] { "" }
    }. It may add computers here sharing like it. { $introduces ->
    [some] { $others ->
        [one] "{ $target }" is then also paired with your other computer.
       *[other] "{ $target }" is then also paired with your { $others } other computers.
    }{ " " }
   *[none] { "" }
    }Only if both show { $digits }.
pair_device_with_computers = Give { $class ->
    [phone] phone
   *[app] desktop app
    } "{ $device }" (key { $key }) standard access{ $targets ->
    [none] ? None of your computers is available right now.
   *[listed] { " " }to: { $computers }? { $class ->
        [phone] Each still has to confirm sign-ins and keys.
       *[app] Each may still have to confirm sign-ins and keys.
    }
    }
pair_device_with_listed_computers = Give { $class ->
    [phone] phone
   *[app] desktop app
    } "{ $device }" (key { $key }) standard access to: { $computers }? { $class ->
    [phone] Each still has to confirm sign-ins and keys.
   *[app] Each may still have to confirm sign-ins and keys.
    }
pair_approved_computer = Pair { $here ->
    [named] "{ $local_computer }"
   *[this_computer] this computer
    } with "{ $target }" (key { $key })? "{ $introducer }" allowed it. The new one shares like one you pair by hand, and may bring its own Alfonso.
pair_introduced_computer_with_alfonso = Pair { $here ->
    [named] "{ $local_computer }"
   *[this_computer] this computer
    } with "{ $target }" (key { $key })? "{ $introducer }" vouches for it. The new one shares like one you pair by hand, and may bring its own Alfonso.
pair_qr_device = Pair "{ $device }" (key { $key }) as { $class ->
    [app] an app
    [sim] a simulated phone
   *[phone] a phone
    } { $access ->
    [group] with "{ $group }" access
    [none] with no operations shared
   *[declared] with standard access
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
record_phone_release_build = Count "{ $phone }" (key { $key }) as running { $verification ->
    [waiting] a release
   *[verified] a verified release
    } of Alfonso? { $verification ->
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
   *[register] Let Alfonso use a new approval key to approve requests from this computer?
    }
set_local_approval_key_on_computers = Let Alfonso use a new approval key? What you allow with it can count on your other computers, too. You can switch that off on each of them.
use_shared_permissions_before_sync = Use the permissions for all your computers here again? What you took away on another computer meanwhile would be allowed here again until that computer is on.
keep_work_in_new_account = This computer was in another CortexKit account. Keep its chats, projects, saved keys and permissions, and go on here?

start_as_new_computer = Give this computer a new identity in Connected Devices? Every pairing on it ends.
