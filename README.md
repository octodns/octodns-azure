## Azure DNS & TrafficManager provider for octoDNS

An [octoDNS](https://github.com/octodns/octodns/) provider that targets [Azure](https://azure.microsoft.com/en-us/services/dns/#overview).

### Installation

#### Command line

```
pip install octodns-azure
```

#### requirements.txt/setup.py

Pinning specific versions or SHAs is recommended to avoid unplanned upgrades.

##### Versions

```
# Start with the latest versions and don't just copy what's here
octodns==0.9.14
octodns-azure==0.0.1
```

##### SHAs

```
# Start with the latest/specific versions and don't just copy what's here
-e git+https://git@github.com/octodns/octodns.git@9da19749e28f68407a1c246dfdf65663cdc1c422#egg=octodns
-e git+https://git@github.com/octodns/octodns-azure.git@ec9661f8b335241ae4746eea467a8509205e6a30#egg=octodns_azure
```

### Configuration

```yaml
providers:
  azure:
    class: octodns_azure.AzureProvider
    # Current support of authentication of access to Azure services is
    # either using a Service Principal or deferring to an already authenticated
    # `az` CLI instance.
    # https://docs.microsoft.com/en-us/azure/azure-resource-manager/
    #                        resource-group-create-service-principal-portal
    # https://learn.microsoft.com/en-us/cli/azure/
    #
    # The authentication method, either 'client_secret' or 'cli'. This is
    # 'client_secret' by default
    client_credential_method: 'client_secret'
    # The Azure Active Directory Application ID (aka client ID). Required for
    # the 'client_secret' credential method.
    client_id: env/AZURE_APPLICATION_ID
    # Authentication Key Value: (note this should be secret). Required for the
    # 'client_secret' credential method
    key: env/AZURE_AUTHENTICATION_KEY
    # Directory ID (aka tenant ID):
    directory_id: env/AZURE_DIRECTORY_ID
    # Subscription ID:
    sub_id: env/AZURE_SUBSCRIPTION_ID
    # Resource Group name:
    resource_group: 'TestResource1'
    # All are required to authenticate.
    # Azure RetryPolicy Settings all of them are optional.
    # https://azuresdkdocs.blob.core.windows.net/$web/python/azure-core/1.9.0/azure.core.pipeline.policies.html?highlight=retrypolicy#azure.core.pipeline.policies.RetryPolicy
    # Total_retries default 10
    #client_total_retries: 10
    # status_retries default 3
    #client_status_retries: 3
    # The maximum number of record sets to return per page.
    # https://learn.microsoft.com/en-us/rest/api/dns/record-sets/list-by-dns-zone
    # Top default 100
    #top: 100
    # Azure AD authentication URL
    # defaults to: https://login.microsoftonline.com
    # docs: https://learn.microsoft.com/en-us/python/api/azure-identity/azure.identity.clientsecretcredential?view=azure-python#parameters
    #authority: https://management.azure.com
    # ARM Management URL
    # defaults to: https://management.azure.com
    # docs: https://docs.microsoft.com/en-us/python/api/azure-mgmt-resource/azure.mgmt.resource.applicationclient?view=azure-python#parameters
    #base_url: https://management.azure.com
    # How long, in seconds, apply waits for Azure to finish signing or
    # unsigning a zone. Only used for zones with DNSSEC configured.
    # Default 900
    #dnssec_timeout: 900
```

The variables starting with `env/` above can be hidden in environment variables and octoDNS will automatically search for them in the shell. It is possible to also hard-code into the config file: eg, resource_group.

For management of DNS zones on [Azure Private DNS](https://learn.microsoft.com/en-us/azure/dns/private-dns-overview), use `class: octodns_azure.AzurePrivateProvider`. Note that this provider does not support dynamic records or root NS records.

### Support Information

#### Records

AzureProvider supports A, AAAA, CAA, CNAME, DS, MX, NS, PTR, SRV, and TXT. AzurePrivateProvider supports the same types except DS.

Azure only has DS record sets in its `2023-07-01-preview` API version, so AzureProvider reads and writes DS record sets through that version and every other type through its default version. Listing a zone's records takes one extra request for its DS record sets.

Azure doesn't support empty TXT values. By default, planning fails. If `strict_supports` is `false`, the provider logs a warning and omits them. If a record has only empty values, the whole record is omitted, which deletes any existing TXT record with that name.

#### Root NS Records

AzureProvider supports root NS record management, but Azure requires that its own name servers are present in the list. If your configured name servers does not include them the provider will still leave them in place to comply.

#### Dynamic

AzureProvider has beta supports dynamic records.

Please read https://github.com/octodns/octodns/pull/706 for an overview of how dynamic records are designed and caveats of using them.

#### Healthchecks

AzureProvider supports the following healthcheck options for dynamic records (from [official documentation](https://docs.microsoft.com/en-us/azure/traffic-manager/traffic-manager-monitoring#configure-endpoint-monitoring)):

| Key | Description | Default |
|--|--|--|
| interval | This value specifies how often an endpoint is checked for its health from a Traffic Manager probing agent. You can specify two values here: 30 seconds (normal probing) and 10 seconds (fast probing). If no values are provided, the profile sets to a default value of 30 seconds. Visit the [Traffic Manager Pricing](https://azure.microsoft.com/pricing/details/traffic-manager) page to learn more about fast probing pricing. | 30 |
| timeout | This property specifies the amount of time the Traffic Manager probing agent should wait before considering a health probe check to an endpoint a failure. If the Probing Interval is set to 30 seconds, then you can set the Timeout value between 5 and 10 seconds. If no value is specified, it uses a default value of 10 seconds. If the Probing Interval is set to 10 seconds, then you can set the Timeout value between 5 and 9 seconds. If no Timeout value is specified, it uses a default value of 9 seconds. | 10 or 9 |
| num_failures | This value specifies how many failures a Traffic Manager probing agent tolerates before marking that endpoint as unhealthy. Its value can range between 0 and 9. A value of 0 means a single monitoring failure can cause that endpoint to be marked as unhealthy. If no value is specified, it uses the default value of 3. | 3 |

```
---
  octodns:
    azuredns:
      healthcheck:
        interval: 10
        timeout: 7
        num_failures: 4
```

#### DNSSEC

AzureProvider can sign and unsign public zones through the zone's `dnssec` config in octoDNS. This relies on DNSSEC support in octoDNS core that hasn't been released yet. Azure Private DNS zones can't be signed.

```yaml
zones:
  example.com.:
    sources:
      - config
    targets:
      - azure
    dnssec:
      enabled: true
```

* Azure generates and manages the keys. It signs with ECDSAP256SHA256 (algorithm 13) only and uses compact NSEC for denial of existence. It rolls the zone-signing key automatically.
* Signing and unsigning are long-running operations. Apply starts them after the zone's record changes and waits for up to `dnssec_timeout` seconds. If one hasn't finished by then, apply logs a warning and carries on. The operation keeps running at Azure, and later plans report it as in progress and plan no DNSSEC change for the zone until it finishes.
* If Azure reports that an earlier operation failed or was canceled, every plan logs a warning with that state and plans the configured operation again. `octodns-dnssec` shows the same warning. If the warning keeps coming back, the operation keeps failing at Azure; check the zone there.
* After signing a zone, apply logs its DS records at INFO, on a best-effort basis. Once Azure's nameservers are the only ones in the zone's delegation, add one of them at your registrar or in the parent zone to turn on validation. When octoDNS manages the parent zone, `octodns-dnssec --output-format records` prints them as a DS record for the parent zone's YAML.
* If signing is still in progress when apply stops waiting, the DS records aren't available yet and apply logs that instead. Run `octodns-dnssec` once Azure has finished signing to get them.
* Azure doesn't report a state for each key, so `octodns-dnssec --verify` expects every key it reports to be served. Azure's keys are only reported once signing has finished. While Azure is still turning signing on, or after an operation failed or was canceled, the provider reports no keys and `--verify` skips its comparisons with them.
* Uses the Azure DNS `2023-07-01-preview` API version for DNSSEC operations only. The credential needs the `Microsoft.Network/dnszones/dnssecConfigs/default/read`, `/write`, and `/delete` permissions.

### Development

See the [/script/](/script/) directory for some tools to help with the development process. They generally follow the [Script to rule them all](https://github.com/github/scripts-to-rule-them-all) pattern. Most useful is `./script/bootstrap` which will create a venv and install both the runtime and development related requirements. It will also hook up a pre-commit hook that covers most of what's run by CI.
