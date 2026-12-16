"""One horizontal pipe line per account: mail:pass | capture...

Capture dict is the checker's 54-row capture
(~/workspace/netflix-checker-bot/crunchy.py). Everything available is
included; missing values are hidden entirely (Mohamad
2026-12-15), never invented. Country carries
its flag emoji: 🇧🇷 Brazil (BR).
"""

import re as _re
from datetime import date as _date

COUNTRY_NAMES = {
    "US": "United States", "GB": "United Kingdom", "BR": "Brazil",
    "IN": "India", "FR": "France", "DE": "Germany", "ES": "Spain",
    "IT": "Italy", "MX": "Mexico", "AR": "Argentina", "CL": "Chile",
    "CO": "Colombia", "PE": "Peru", "VE": "Venezuela", "EC": "Ecuador",
    "GT": "Guatemala", "DO": "Dominican Republic", "HN": "Honduras",
    "PY": "Paraguay", "BO": "Bolivia", "UY": "Uruguay", "CR": "Costa Rica",
    "PA": "Panama", "CU": "Cuba", "PR": "Puerto Rico", "CA": "Canada",
    "AU": "Australia", "NZ": "New Zealand", "JP": "Japan", "KR": "South Korea",
    "ID": "Indonesia", "MY": "Malaysia", "PH": "Philippines",
    "SG": "Singapore", "TH": "Thailand", "VN": "Vietnam", "HK": "Hong Kong",
    "TW": "Taiwan", "CN": "China", "EG": "Egypt", "SA": "Saudi Arabia",
    "AE": "UAE", "QA": "Qatar", "KW": "Kuwait", "IQ": "Iraq",
    "JO": "Jordan", "LB": "Lebanon", "PS": "Palestine", "IL": "Israel",
    "TR": "Turkey", "MA": "Morocco", "DZ": "Algeria", "TN": "Tunisia",
    "NG": "Nigeria", "ZA": "South Africa", "KE": "Kenya", "GH": "Ghana",
    "PL": "Poland", "NL": "Netherlands", "BE": "Belgium", "SE": "Sweden",
    "NO": "Norway", "DK": "Denmark", "FI": "Finland", "IE": "Ireland",
    "PT": "Portugal", "AT": "Austria", "CH": "Switzerland",
    "CZ": "Czechia", "HU": "Hungary", "RO": "Romania", "GR": "Greece",
    "UA": "Ukraine", "RU": "Russia", "PK": "Pakistan", "BD": "Bangladesh",
    "LK": "Sri Lanka", "NP": "Nepal", "MM": "Myanmar", "KH": "Cambodia",
    "ZZ": "Unknown",
}


def flag_emoji(code):
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha() or code == "ZZ":
        return "🌍"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)


def country_label(code):
    code = (code or "").strip().upper()
    if not code:
        return None
    name = COUNTRY_NAMES.get(code, code)
    return "%s %s (%s)" % (flag_emoji(code), name, code)


def is_missing(value):
    """Missing capture value: hidden from rendering entirely."""
    if value is None or value == "" or value == [] or value == {}:
        return True
    if isinstance(value, str):
        text = value.strip()
        return (not text or text == "—" or text.startswith("— ")
                or text.startswith("— ("))
    return False


def _v(value):
    if is_missing(value):
        return None
    if value is True:
        return "Yes"
    if value is False:
        return "No"
    text = str(value).replace("|", "/").replace("\n", " ").strip()
    return None if is_missing(text) else text


def payment_label(cap):
    """Human payment segment: method + brand/last4 or PayPal/Pix/UPI."""
    method = cap.get("payment_method")
    parts = []
    if method:
        parts.append(str(method))
    brand = cap.get("card_brand") or cap.get("payment_brand")
    last4 = cap.get("card_last4") or cap.get("payment_last4")
    if brand:
        parts.append(str(brand))
    if last4:
        parts.append("****%s" % last4)
    if cap.get("paypal"):
        parts.append("PayPal: %s" % cap["paypal"])
    if cap.get("pix"):
        parts.append("Pix: %s" % cap["pix"])
    if cap.get("upi"):
        parts.append("UPI: %s" % cap["upi"])
    if not parts and cap.get("payment_source"):
        parts.append("via %s" % cap["payment_source"])
    if not parts and cap.get("payment_name"):
        parts.append(str(cap["payment_name"]))
    return _v(" ".join(parts) if parts else None)


def _expiry_value(cap):
    for key in ("expiry", "next_billing", "next_payment_date",
                "expiration_date", "valid_until"):
        if not is_missing(cap.get(key)):
            return cap[key]
    return None


def _days_left_value(cap):
    if not is_missing(cap.get("days_left")):
        return cap["days_left"]
    expiry = _expiry_value(cap)
    m = _re.match(r"(\d{4})-(\d{2})-(\d{2})", str(expiry or ""))
    if not m:
        return None
    try:
        end = _date(int(m.group(1)), int(m.group(2)),
                    int(m.group(3)))
    except ValueError:
        return None
    days = (end - _date.today()).days
    return days if days >= 0 else None


def _games_count(cap):
    """Exact Steam games count: API count, else names/appids length."""
    count = cap.get("games_count")
    if count is not None:
        return count
    names = cap.get("games_names") or cap.get("games_appids")
    return len(names) if names else None


def _games_list(cap):
    names = [str(g).strip() for g in (cap.get("games_names") or [])
             if str(g).strip()]
    return "; ".join(names) or None


# (label, capture key or callable) — order matches buyer interest:
# country+flag first, then plan/subscription, payment, account.
FIELDS = [
    ("Country", lambda c: country_label(c.get("country"))),
    ("Plan", "plan"),
    ("LeaguePass", "league_pass"),
    ("Service", "service_name"),
    ("Provider", "provider"),
    ("GamesCount", _games_count),
    ("Games", _games_list),
    ("PlanSKU", "plan_sku"),
    ("PlanDetail", "plan_detail"),
    ("Streams", "streams"),
    ("Subscribable", "subscribable"),
    ("Expiry", _expiry_value),
    ("NextBilling", lambda c: c.get("next_billing")
     or c.get("next_payment_date")),
    ("DaysLeft", _days_left_value),
    ("Since", "since"),
    ("AutoRenew", "auto_renew"),
    ("FreeTrial", lambda c: c.get("active_free_trial")
     if c.get("active_free_trial") is not None
     else c.get("trial")),
    ("TrialEnd", "trial_end"),
    ("SubStatus", "subscription_status"),
    ("OnHold", "on_hold"),
    ("InGrace", "in_grace"),
    ("Expired", "is_expired"),
    ("PackageStatus", "package_status"),
    ("Cancelled", "cancelled"),
    ("CancellationDate", "cancellation_date"),
    ("Price", "price"),
    ("NextAmount", "next_billing_amount"),
    ("Currency", "currency"),
    ("Discount", "discount"),
    ("MonthlyEq", "monthly_eq"),
    ("Cycle", "cycle"),
    ("Payment", payment_label),
    ("PaymentSource", "payment_source"),
    ("PaymentStatus", "payment_status"),
    ("Invoice", lambda c: _v(" ".join(
        str(x) for x in (c.get("invoice_status"),
                         c.get("invoice_amount"),
                         c.get("invoice_date")) if x) or None)),
    ("AdFree", lambda c: c.get("ad_free") if c.get("ad_free")
     is not None else (("no_ads" in (c.get("benefits") or []))
                       if c.get("benefits") else None)),
    ("Entitlements", lambda c: c.get("entitlements")
     or c.get("benefits_list")),
    ("Vendor", lambda c: c.get("vendor") or c.get("payment_source")),
    ("BilledVia", lambda c: c.get("billed_via")
     or c.get("vendor") or c.get("payment_source")),
    ("Name", lambda c: c.get("name") or c.get("full_name")),
    ("Username", lambda c: c.get("username")
     or c.get("profile_name")),
    ("PlanType", lambda c: c.get("plan_type") or c.get("tier")
     or c.get("plan")),
    ("License", lambda c: c.get("license") or c.get("subscription")
     or c.get("plan")),
    ("Region", lambda c: c.get("region") or c.get("country")),
    ("Profile", "profile_name"),
    ("Profiles", "profiles_count"),
    ("ProfilesList", "profiles_list"),
    ("Devices", "devices_count"),
    ("EmailVerified", "email_verified"),
    ("Phone", "phone"),
    ("MemberSince", "member_since"),
    ("FavoriteTeams", "favorite_teams"),
    ("FavoritePlayers", "favorite_players"),
    ("AccountID", "account_id"),
    ("Maturity", "maturity_rating"),
    ("CheckedAt", "checked_at"),
]


# Extra capture fields appended only when present (generic
# status/balance/orders) so other products' pipe
# lines stay exactly as before.
EXTRA_FIELDS = [
    ("DedicatedIP", "dedicated_ip"),
    ("RapidRating", "rating_rapid"),
    ("BlitzRating", "rating_blitz"),
    ("BulletRating", "rating_bullet"),
    ("DailyRating", "rating_daily"),
    ("Followers", "followers"),
    ("LastOnline", "last_online"),
    ("BillingCycle", "billing_cycle"),
    ("ActiveSessions", "active_sessions"),
    ("QueuePosition", "queue_position"),
    ("Queue", "queue_status"),
    ("Servers", "servers_count"),
    ("ServerList", "servers"),
    ("DeviceList", "devices"),
    ("FirstPayment", "first_payment"),
    ("LastPayment", "last_payment"),
    ("PortForwarding", "port_forwarding"),
    ("AddOns", "addons"),
    ("ProxyUsername", "proxy_username"),
    # PureVPN script capture (2026-12-16), no VPN/proxy
    # password extraction anywhere.
    ("PlanCode", "plan_code"), ("PlanType", "plan_type"),
    ("SubscriptionType", "subscription_type"),
    ("SubscriptionID", "subscription_id"),
    ("StartDate", "start_date"),
    ("BillingInterval", "billing_interval"),
    ("BillingType", "billing_type"),
    ("AccountType", "account_type"),
    ("UserType", "user_type"), ("MAType", "ma_type"),
    ("ServiceOrigin", "service_origin"),
    ("TotalPrice", "total_price"), ("Tax", "tax"),
    ("AddOnsTotal", "addons_total"),
    ("MultiLogin", "multi_login"),
    ("TrialDays", "trial_days"),
    ("TrialStarted", "trial_started"),
    ("TrialEnds", "trial_ends"),
    ("ExpiryReason", "expiry_reason"),
    ("CanceledAt", "canceled_at"), ("Paused", "paused"),
    ("Churn", "churn"), ("FamilyPlan", "has_family"),
    ("Teams", "has_teams"), ("VolumePlan", "has_volume"),
    ("FamilyEligibility", "family_eligibility"),
    ("MaxUpgrade", "max_upgrade"),
    ("DevicesList", "devices_list"),
    ("PaymentExpires", "payment_expires"),
    ("PaymentCountry", "payment_country"),
    ("FreeTrialDuration", "free_trial_duration"),
    ("ProfileType", "profile_type"),
    ("HasPassword", "has_password"),
    ("Risk", "risk"),
    ("Status", "status"),
    ("AccountStatus", "account_status"),
    ("Suspended", "suspended"),
    ("BalanceUSD", "balance_usd"),
    ("Balance", "balance"),
    ("PendingBalance", "pending_balance"),
    ("Seller", "seller"),
    ("Orders", "orders"),
    ("ChatWrite", "chat_write"),
    ("TwoFA", "twofa"),
    ("Withdrawal", "withdrawal_method"),
    ("Payoneer", "payoneer"),
    ("SavedCard", "saved_card"),
    ("PendingReviewsBlock", "pending_reviews_blocking"),
    ("TrialCreated", "trial_created"),
    ("ISP", "isp_contract"), ("OS", "os"),
    ("ClientID", "client_id"), ("2FA", "two_factor"),
    ("EmailOTP", "two_factor_email_otp"),
    ("Suspicious", "suspicious"),
    ("SocialAuth", "social_auth"),
    ("AffiliateID", "affiliate_id"),
    ("Promo", "affiliate_promo_code"),
    ("AffiliateIntegrated", "affiliate_integrated"),
    ("Bundle", "bundle"), ("AdsTier", "ads"),
    ("EntitlementsCount", "entitlements_count"),
    ("IsSubscriber", "is_subscriber"),
    ("Subscriptions", "subscriptions_count"),
    ("ProfileNames", "profile_names"),
    ("KidsProfiles", "kids_profiles"),
    ("Downloads", "downloads"), ("GroupWatch", "coplay"),
    ("SourceProvider", "source_provider"),
    ("ProfilesDetail", "profiles_detail"),
    ("AvatarIDs", "avatar_ids"), ("Languages", "languages"),
    ("Consent", "consent"), ("Gender", "gender"),
    ("BirthYear", "birth_year"), ("Features", "features"),
    ("LocationCountry", "location_country"),
    ("HomeCountry", "home_country"),
    ("AdsSupported", "ads_supported"),
    ("SubscriptionDetail", "subscription_detail"),
    ("EntitlementsDetail", "entitlements_detail"),
    ("PaymentDetail", "payment_detail"),
    ("StartDate", "start_date"), ("Offer", "offer"),
    ("SourceType", "source_type"),
    ("UserVerified", "user_verified"),
    ("SupportedLocation", "in_supported_location"),
    ("ActiveProfile", "active_profile"),
    ("PINProfiles", "pin_locked_profiles"),
    ("Partner", "partner"),
    ("DevicePlatform", "device_platform"),
    ("Credits", "credits"), ("CloudStorage", "cloud_storage"),
    ("IsVIP", "is_vip"), ("ScreenName", "screen_name"),
    ("EmailCollected", "email_collected"),
    ("PhoneCollected", "phone_collected"),
    ("NewUser", "new_user"), ("Blocked", "is_blocked"),
    ("ConnectedAccounts", "connects_count"),
    ("RegionIDC", "biz_target_idc"),
    ("DisplaySubscription", "display_subscription"),
    ("VIPType", "vip_type"), ("VIPValidity", "vip_validity"),
    ("VIPTags", "vip_tags"), ("Benefits", "benefits"),
    ("PanelButton", "panel_button"),
    ("Expires", "expires"), ("Days", "days_left"),
    ("Last4", "card_last4"), ("Brand", "card_brand"),
    ("CardExp", "card_expiry"),
    ("LicenseCode", "license_code"),
    ("OVPN", "ovpn"), ("PPTP", "pptp"),
    ("DevicesLimit", "devices_limit"),
    ("OTPRequired", "otp_required"),
    # Formula 1 promoted rows (2026-12-15)
    ("AppSource", "app_source"),
    ("Eligibility", "eligibility"),
    ("SubscriptionID", "subscription_id"),
    ("SubscriptionItemID", "subscription_item_id"),
    ("RightsGroup", "rights_group_id"),
    ("Marketing", "marketing"),
    ("Locale", "locale"),
    ("CSGSubscriberID", "csg_subscriber_id"),
    ("SubscriberID", "subscriber_id"),
    ("Membership", "membership"),
    ("OriginCountry",
     lambda c: country_label(c.get("origin_country"))),
    # Duolingo + Shudder rows (2026-12-15)
    ("Super", "super"), ("FamilyPlan", "family_plan"),
    ("FamilyRole", "family_role"),
    ("FamilyMembers", "family_members"),
    ("FamilyPending", "family_pending_invites"),
    ("FamilyFreeSlots", "family_free_slots"),
    ("FamilyInvite", "family_invite_link"),
    ("Streak", "streak"), ("CurrentStreak", "current_streak"),
    ("LongestStreak", "longest_streak"),
    ("TotalXP", "total_xp"), ("XPGoal", "xp_goal"),
    ("Gems", "gems"), ("Hearts", "health"),
    ("Courses", "courses_summary"),
    ("CurrentCourse", "current_course"),
    ("FromLanguage", "from_language"),
    ("LearningLanguage", "learning_language"),
    ("League", "league"), ("LeagueRank", "league_rank"),
    ("LeagueScore", "league_score"),
    ("Achievements", "achievements"),
    ("Following", "friends_following"),
    ("Followers", "friends_followers"),
    ("Lessons", "session_count"),
    ("LinkedLogins", "linked_logins"),
    ("Timezone", "timezone"), ("Location", "location"),
    ("PaymentMethods", "payment_methods"),
    ("SuperRenewer", "super_renewer"),
    ("PlanFamily", "plan_family"),
    ("LicenceType", "licence_type"),
    ("Period", "period"), ("RenewalPrice", "renewal_price"),
    ("MaxConcurrency", "max_concurrency"),
    ("CardExpiry", "card_expiry"), ("CardsCount", "cards_count"),
    ("TrialEligibility", "trial_eligibility"),
    ("DiscountStatus", "discount_status"),
    ("PurchaseDate", "purchase_date"),
    ("PaymentEvent", "payment_event"),
    ("EmailUpdateStatus", "email_update_status"),
    ("PasswordStatus", "password_status"),
    ("Language", "language"), ("Role", "role"),
    # Anghami + DAZN rows (2026-12-15)
    ("Type", "type"), ("IsGold", "is_gold"),
    ("IsFamily", "is_family"), ("IsStudent", "is_student"),
    ("IsCompanion", "is_companion"),
    ("FamilyCount", "family_count"),
    ("OperatorPlan", "operator_plan"),
    ("SubscriptionSource", "subscription_source"),
    ("Purchases", "purchases_count"),
    ("OfflineLimit", "offline_limit"),
    ("AudioQuality", "audio_quality"),
    ("DownloadsCount", "downloads_count"),
    ("Playlists", "playlists_count"),
    ("LoginMethod", "login_method"), ("City", "city"),
    ("UserCountry", "user_country"),
    ("RegistrationDays", "registration_days"),
    ("LoginDays", "login_days"),
    ("ExpiredFlag", "expired_flag"),
    ("GracePeriod", "grace_period"), ("Churned", "churned"),
    ("Features", "free_plus_features"),
    ("Verified", "verified"), ("Birthdate", "birthdate"),
    ("PlanID", "plan_id"), ("PlanPeriod", "plan_period"),
    ("NextPaymentAmount", "next_payment_amount"),
    ("ConcurrentStreams", "concurrent_streams"),
    ("DeviceLimit", "device_limit"),
    # Pandora rows (2026-12-16)
    ("Branding", "branding"), ("Flags", "flags"),
    ("Comped", "comped"),
    # KOCOWA rows (2026-12-16)
    ("Entitlement", "entitlement"),
    ("IsEntitled", "is_entitle"), ("ProductID", "product_id"),
    ("Period", "period"), ("Duration", "duration"),
    ("UserType", "user_type"),
    # Tabii / Pluto TV rows (2026-12-16)
    ("Language", "language"), ("Profiles", "profiles_count"),
    ("Devices", "devices_count"), ("ProfileType", "profile_type"),
    ("UserStatus", "user_status"), ("OptIn", "opt_in"),
    ("PackageSource", "package_source"),
    ("PackageStatus", "package_status"),
    # Deezer rows (2026-12-15)
    ("OfferName", "offer_name"),
    ("Family", "family"),
    ("FamilyMembersCount", "family_members_count"),
    ("FamilyMaxMembers", "family_max_members"),
    ("LosslessHiFi", "lossless"),
    ("ExplicitLevel", "explicit_level"),
    # Render rows (2026-12-15)
    ("Tier", "tier"), ("BillingStatus", "billing_status"),
    # FOX One rows (2026-12-15)
    ("ProductFamily", "product_family"),
    ("OtherProducts", "other_products"),
    ("Platform", "platform"), ("DMA", "dma"),
    ("PauseAllowed", "pause_allowed"),
    ("AccountType", "account_type"), ("UserType", "user_type"),
    ("Address", "address"),
    ("SocialLogin", "social_login"), ("Newsletter", "newsletter"),
    ("ProfileComplete", "profile_complete"),
    ("TVProviderStatus", "tv_provider_status"),
    ("BillingCountry", "billing_country"),
    ("Workspace", "workspace_name"), ("WorkspaceRole", "role"),
    ("ProjectsCount", "projects_count"),
    ("ServicesUsed", "services_used"),
    ("ServicesLimit", "services_limit"),
    ("Databases", "databases"), ("Redis", "redises"),
    ("Workflows", "workflow_services"),
    ("APIKeysCount", "api_keys_count"),
    ("APIPlan", "api_plan"), ("ChatPlan", "chat_plan"),
    ("CodePlan", "code_plan"), ("OrgTier", "org_tier"),
    ("OrgKind", "org_kind"), ("Org", "org_name"),
    ("CreditsEntries", "credits_count"),
    ("CreditBalance", "credit_balance"),
    ("ChatsCount", "chats_count"),
    ("SessionsCount", "sessions_count"),
    ("PaymentMethodsCount", "payment_methods_count"),
    ("CleanupDone", "cleanup_done"),
    ("DeletedOnAdd", "deleted_on_add"),
    ("UnbilledCharges", "unbilled_charges_amount"),
    ("UnbilledCount", "unbilled_charges_count"),
    ("UnbilledInvoice", "unbilled_invoice_status"),
    ("BandwidthUsedMB", "bandwidth_used_mb"),
    ("BandwidthTotalMB", "bandwidth_total_mb"),
    ("RuntimeUsed", "runtime_used"),
    ("RuntimeTotal", "runtime_total"),
    ("DomainsUsed", "domains_used"),
    ("TeamMembers", "team_members"),
    ("HIPAA", "hipaa"), ("OTPStatus", "otp_status"),
    ("AccountCreated", "account_created"),
    # Viki rows (2026-12-16)
    ("PlanCode", "plan_code"), ("Subscriber", "subscriber"),
    ("Username", "username"), ("Name", "name"),
    ("UserID", "user_id"), ("Vertical", "vertical"),
    ("Watchlater", "watchlater_count"),
    ("Followers", "followers_count"),
    # NBA rows (2026-12-15)
    ("Attributes", "attributes"),
    ("SubscriptionID", "subscription_id"),
    ("ProductID", "product_id"), ("PlanID", "plan_id"),
    ("ServiceID", "service_id"), ("Channel", "channel_partner"),
    ("ValidFrom", "valid_from"), ("StartDate", "start_date"),
    ("CancelDate", "cancel_date"), ("GraceUntil", "grace_until"),
    ("TrialEnd", "trial_end"), ("RenewalPrice", "renewal_price"),
    ("Tax", "tax"), ("TotalPaid", "total_price"),
    ("PaymentType", "payment_type"),
    ("CardExpiry", "card_expiry"),
    ("ActiveSubs", "active_subscriptions"),
    ("SubsDetail", "subscriptions_detail"),
    ("AccountStatus", "account_status"),
    ("State", "state"), ("City", "city"),
    ("LastLogin", "last_login"), ("Updated", "updated_at"),
    ("Language", "language"), ("Timezone", "timezone"),
    ("Notifications", "notifications"),
    ("Marketing", "marketing_opt_in"),
    ("HasPassword", "has_password"),
    ("TeamsCount", "favorite_teams_count"),
    ("PlayersCount", "favorite_players_count"),
    # Steam rows (2026-12-15): plans by games, games list in
    # delivery, wallet/bans/clean, Guard, inventory/market.
    ("PlanCode", "plan_code"), ("SteamID", "steam_id"),
    ("SteamID3", "steam_id3"), ("Persona", "persona_name"),
    ("RealName", "real_name"), ("CustomURL", "custom_url"),
    ("ProfileURL", "profile_url"),
    ("AccountAgeDays", "account_age_days"),
    ("OnlineState", "online_state"),
    ("Privacy", "privacy_state"),
    ("ProfilePublic", "profile_public"),
    ("Limited", "limited_account"),
    ("GuardRequired", "guard_required"),
    ("GuardTypes", "guard_types"),
    ("TopGames", "top_games"),
    ("MostPlayed", "most_played_game"),
    ("TotalPlaytimeH", "total_playtime_hours"),
    ("Playtime2wkH", "playtime_2weeks_hours"),
    ("GamesNeverPlayed", "games_never_played"),
    ("RecentGames", "recent_games"),
    ("AchievementsTop", "achievements_top"),
    ("LibraryValueUSD", "library_value_usd"),
    ("MostExpensiveGame", "most_expensive_game"),
    ("GamePricesTop", "game_prices_top"),
    ("SteamLevel", "steam_level"), ("PlayerXP", "player_xp"),
    ("BadgesCount", "badges_count"),
    ("Wallet", "wallet_balance"),
    ("WalletAmount", "wallet_amount"),
    ("WishlistCount", "wishlist_count"),
    ("MarketListings", "market_listings"),
    ("VACBanned", "vac_banned"),
    ("VACBans", "vac_bans_count"),
    ("GameBans", "game_bans_count"),
    ("CommunityBanned", "community_banned"),
    ("EconomyBan", "economy_ban"),
    ("DaysSinceBan", "days_since_last_ban"),
    ("CleanAccount", "clean_account"),
    ("FriendsCount", "friends_count"),
    ("GroupsCount", "groups_count"),
    ("Groups", "groups_names"),
    ("InventoryTotal", "inventory_total_items"),
    ("InventoryTop", "inventory_top_items"),
    ("InventoryValueUSD", "inventory_value_usd"),
    ("LicensesCount", "licenses_count"),
    ("SteamPoints", "steam_points"),
    # Hotspot Shield full capture (2026-12-15)
    ("CancelType", "cancel_type"),
    ("ActiveSubscriptions", "subscriptions_active"),
    ("SubscriptionsDetail", "subscriptions_detail"),
    ("Payments", "payments_count"),
    ("PaymentsTotal", "payments_total"),
    ("PaymentsDetail", "payments_detail"),
    ("PaymentNames", "payment_names"),
    ("FamilySeatsUsed", "family_seats_used"),
    ("FamilyOwner", "family_owner"),
    ("FamilyExpiry", "family_expiry"),
    ("FamilyMembersDetail", "family_members_detail"),
    ("DevicePlatforms", "device_platforms"),
    ("DeviceLastSign", "device_last_sign"),
    ("DeviceFirstSign", "device_first_sign"),
    ("Apps", "apps"), ("AppsCount", "apps_count"),
    ("AppsDisabled", "apps_disabled"),
    ("AppsDetail", "apps_detail"),
    ("Notifications", "notifications"),
    ("NotificationsCount", "notifications_count"),
    ("NotificationsDetail", "notifications_detail"),
    ("RouterLocations", "router_locations"),
    ("RouterLocationsCount", "router_locations_count"),
    ("Newsletter", "newsletter"),
    ("TwoFAMethod", "twofa_method"),
    ("PasswordChanged", "password_changed"),
    ("LastLogin", "last_login"),
    ("UpdatedAt", "updated_at"),
    ("ReferralCode", "referral_code"),
    ("PartnerID", "partner_id"), ("VendorID", "vendor_id"),
    # TunnelBear full capture (2026-12-15)
    ("BearType", "bear_type"),
    ("DataLeft", "data_left"), ("DataCap", "data_cap"),
    ("DataPercentLeft", "data_percent_left"),
    ("NextDataReset", "next_data_reset"),
    ("MfaStatus", "mfa_status"),
    ("YearlyPurchase", "yearly_purchase"),
    ("MobileOnly", "mobile_only"), ("TeamRole", "team_role"),
    ("DataUsed", "data_used"),
    ("DataPercentUsed", "data_percent_used"),
    ("UnlimitedData", "unlimited_data"),
    ("PurchaseDate", "purchase_date"),
    ("RenewalPrice", "renewal_price"),
    ("Discount", "discount"), ("GOTBActive", "active_gotb"),
    ("TeamName", "team_name"), ("TeamID", "team_id"),
    ("TeamMembers", "team_member_count"),
    ("TeamAdmins", "team_admins_count"),
    ("TeamMembersDetail", "team_members_detail"),
    ("TeamPendingInvites", "team_pending_count"),
    ("TeamPendingDetail", "team_pending_detail"),
    ("TeamDomain", "team_domain"),
    ("TeamDomainSignup", "team_domain_signup"),
    ("TeamBillingContact", "team_billing_contact"),
    ("TeamCard", "team_card"),
    ("TeamDunning", "team_dunning_state"),
    ("TeamCancelled", "team_cancelled"),
    ("TeamExpiry", "team_expiry"),
    ("DeviceLimit", "device_limit"),
    ("DevicesDetail", "devices_detail"),
    ("FirstPaymentDate", "first_payment_date"),
    ("LastPaymentDate", "last_payment_date"),
    ("LastPaymentAmount", "last_payment_amount"),
    ("LastPaymentMethod", "last_payment_method"),
    ("LastPaymentProduct", "last_payment_product"),
    ("CancelDate", "cancel_date"),
    ("RecoveryCodes", "recovery_codes"),
    # AMC+ rows (2026-12-15): file-style + more
    ("PlanDisplay", "plan_display"), ("IsTrial", "is_trial"),
    ("TrialRedeemed", "trial_redeemed"),
    ("TrialPeriod", "trial_period"), ("Store", "store"),
    ("EntitlementStatus", "entitlement_status"),
    ("EntitlementSource", "entitlement_source"),
    ("EntitlementCreated", "entitlement_created"),
    ("Promo", "promo"), ("PaidPrice", "paid_price"),
    ("PauseState", "pause_state"),
    ("SubscriptionUpdated", "subscription_updated"),
    ("ActiveLicences", "active_licences"),
    ("ActiveLicencesCount", "active_licences_count"),
    ("LicencesCount", "licences_count"),
    ("BillingState", "billing_state"),
    ("AutoAdvance", "auto_advance"),
    ("LicenceID", "licence_id"), ("PlanFamily", "plan_family"),
    ("Downloads", "downloads"), ("BilledVia", "billed_via"),
    # ElevenLabs rows (2026-12-16)
    ("CharactersUsed", "character_count"),
    ("CharacterLimit", "character_limit"),
    ("CharactersRemaining", "characters_remaining"),
    ("CreditsReset", "credits_reset"),
    ("VoiceSlotsUsed", "voice_slots_used"),
    ("VoiceLimit", "voice_limit"),
    ("ProVoicesUsed", "professional_voice_slots_used"),
    ("ProVoiceLimit", "professional_voice_limit"),
    ("InstantCloning", "instant_voice_cloning"),
    ("ProCloning", "professional_voice_cloning"),
    ("BillingPeriod", "billing_period"),
    ("NextInvoice", "next_invoice_amount"),
    ("PaymentIntent", "payment_intent_status"),
    ("OpenInvoices", "open_invoices_count"),
    ("PendingChange", "pending_change"),
    ("SeatType", "seat_type"), ("WorkspaceID", "workspace_id"),
    # Plex TV full-account rows (2026-12-16)
    ("PlexPass", "plex_pass"), ("Roles", "roles"),
    ("Services", "services"), ("BackupCodes", "backup_codes"),
    ("HasPassword", "has_password"),
    ("EmailOnlyAuth", "email_only_auth"),
    ("Protected", "protected"), ("Restricted", "restricted"),
    ("Guest", "guest"), ("MailingList", "mailing_list"),
    ("SubDescription", "subscription_description"),
    ("FeatureList", "subscription_features"),
    ("Home", "home_name"), ("HomeAdmin", "home_admin"),
    ("HomeSize", "home_size"), ("MaxHomeSize", "max_home_size"),
    ("HomeMembers", "home_users"),
    ("GuestEnabled", "guest_enabled"),
    ("OwnedServers", "owned_servers_count"),
    ("ServerList", "servers"),
    ("PlaybackProfile", "playback_profile"),
    ("Settings", "settings"),
]


def capture_line(email, password, cap, category=None):
    """mail:pass | Country [🇧🇷 Brazil (BR)] | Plan [MEGA FAN] | ...
    category (hit/on_hold/expired/free) adds a Category segment
    right after mail:pass; missing fields stay hidden."""
    cap = cap or {}
    segments = ["%s:%s" % (email, password)]
    if category:
        try:
            from classify import category_label
            label = category_label(category)
        except Exception:
            label = str(category)
        segments.append("Category [%s]" % label)
        if str(category).lower() == "problem":
            try:
                from classify import problem_reason
                reason = problem_reason(cap)
            except Exception:
                reason = None
            segments.append("Reason [%s]" % (
                reason or "Account problem"))
    seen_labels = set()
    for label, key in FIELDS + EXTRA_FIELDS:
        if label in seen_labels:
            continue
        value = key(cap) if callable(key) else cap.get(key)
        rendered = _v(value)
        if rendered is not None:
            seen_labels.add(label)
            segments.append("%s [%s]" % (label, rendered))
    extra = cap.get("extra_fields") or {}
    if isinstance(extra, dict):
        for path, value in extra.items():
            rendered = _v(value)
            if rendered is not None:
                segments.append("%s [%s]" % (path, rendered))
    elif isinstance(extra, str) and extra.strip():
        # Some checker modules emit a pre-joined string;
        # never crash delivery on it.
        segments.append("ExtraFields [%s]" % _v(extra))
    line = " | ".join(segments)
    # PureVPN: honest ProxyCount [0], no credential list.
    if cap.get("proxy_username"):
        line = line + "\nProxyCount [0]"
    return line


def render_category_file(category, lines, product_name="Premium"):
    """Admin intake file for one category (hits/free/on-hold/
    expired): header + one horizontal pipe line per account."""
    try:
        from classify import category_label
        label = category_label(category)
    except Exception:
        label = str(category)
    header = [
        "# %s %s accounts" % (product_name, label),
        "# accounts: %d" % len(lines),
        "# format: mail:pass | Category | capture "
        "(one line per account)",
        "",
    ]
    return "\n".join(header + list(lines)) + "\n"


def render_hits_file(order_id, lines, qty=None, product_name="Premium"):
    header = [
        "# %s hits — order #%s" % (product_name, order_id),
        "# accounts: %d%s" % (len(lines),
                              "" if qty is None else " / %d" % qty),
        "# format: mail:pass | capture (one line per account)",
        "",
    ]
    return "\n".join(header + list(lines)) + "\n"
