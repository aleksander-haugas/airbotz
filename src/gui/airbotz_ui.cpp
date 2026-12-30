#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QFrame>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QStackedWidget>
#include <QTabWidget>
#include <QProgressBar>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QAbstractItemView>
#include <QHeaderView>
#include <QLineEdit>
#include <QComboBox>
#include <QDateTime>
#include <QDateEdit>
#include <QSettings>
#include <QTimeZone>
#include <QLocalSocket>
#include <QTimer>
#include <QProcess>
#include <QHash>
#include <QCryptographicHash>
#include <QRegularExpression>
#include <QFontDatabase>
#include <functional>
#include <unistd.h>
#include <sys/stat.h>
#include <pwd.h>
#include <grp.h>
#include <cstdlib>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <QMap>
#include <QSet>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonDocument>
#include <QJsonArray>
#include <QSaveFile>
#include <QStandardPaths>
#include <QFile>
#include <QHostInfo>
#include <QHostAddress>
#include <QEventLoop>
#include <QDialog>
#include <QFormLayout>
#include <QDialogButtonBox>
#include <QMessageBox>
#include <QCheckBox>
#include <QSignalBlocker>
#include <QScrollArea>
#include <QListWidget>
#include <QDirIterator>
#include <QFileInfo>
#include <QDir>
#include <QFont>
#include <QColor>
#include <QStyle>
#include <QPainter>
#include <QPixmap>
#include <QGraphicsOpacityEffect>
#include <QPropertyAnimation>
#include <QEasingCurve>
#include <QLocale>
#include <QStringList>
#include <memory>
#include <algorithm>
#include <utility>
#include "jail_activity.h"
#include "service_activity.h"


static QHash<QString,QString> gUiTranslations;
static QString gUiLanguage="es";

static QString uiText(const QString &key) {
    return gUiTranslations.value(key,key);
}


static QString auditRecommendationText(const QString &code) {
    static const QHash<QString,QString> keys={
        {"review_root_login_password_auth_empty_passwords_publickey_hostbased_gssapi_keyboard_interactive_authentication_methods_session_limits_and_ssh_log_level","security.audit.recommendation.ssh_auth"},
        {"review_local_account_database","security.audit.recommendation.account_database"},
        {"review_accounts_sharing_unexpected_uids","security.audit.recommendation.account_duplicate_uid"},
        {"review_uid_zero_accounts_and_root_identity","security.audit.recommendation.account_uid_zero"},
        {"review_toor_login_shell_and_home_without_automatic_changes","security.audit.recommendation.account_toor"},
        {"review_wheel_and_operator_memberships_in_system_context","security.audit.recommendation.account_groups"},
        {"review_accounts_assigned_shells_listed_in_etc_shells","security.audit.recommendation.account_shells"},
        {"review_root_home_and_login_shell_for_host_role","security.audit.recommendation.account_root_home"},
        {"review_expired_accounts_and_password_change_policy_contextually","security.audit.recommendation.account_expiry"},
        {"review_login_class_policy_and_limits_in_host_context","security.audit.recommendation.account_login_class"},
        {"review_login_conf_limits_against_host_role_and_session_policy","security.audit.recommendation.account_login_limits"},
        {"review_accounts_with_empty_password_fields","security.audit.recommendation.account_empty_password"},
        {"review_account_password_field_visibility","security.audit.recommendation.account_password_visibility"},
        {"review_locked_and_password_disabled_accounts_in_context","security.audit.recommendation.account_locked"},
        {"review_session_idle_daily_weekly_monthly_limits_for_host_role","security.audit.recommendation.account_session_limits"},
        {"review_superuser_privilege_semantics_before_any_policy_change","security.audit.recommendation.account_superuser_semantics"},
        {"review_sudo_and_doas_policy_file_paths_and_metadata","security.audit.recommendation.privilege_policy_files"},
        {"review_policy_rules_separately_for_scope_and_nopasswd","security.audit.recommendation.privilege_rules"},
        {"review_identity_database_and_authentication_file_ownership_and_permissions","security.audit.recommendation.identity_file_permissions"},
        {"verify_kernel_securelevel_sysctl_availability","security.audit.recommendation.kernel_securelevel_query"},
        {"review_securelevel_policy_and_boot_runtime_consistency","security.audit.recommendation.kernel_securelevel"},
        {"review_rc_conf_securelevel_and_boot_application_without_automatic_changes","security.audit.recommendation.kernel_securelevel_mismatch"},
        {"review_securelevel_policy_for_host_role_and_pf_operational_requirements","security.audit.recommendation.kernel_securelevel_role"},
        {"review_values_against_host_role_and_debugging_requirements","security.audit.recommendation.kernel_process_visibility"},
        {"review_aslr_nxstack_and_wx_policy_for_supported_abis","security.audit.recommendation.kernel_memory_protection"},
        {"review_effective_mitigation_controls_and_cpu_support_without_blind_tuning","security.audit.recommendation.kernel_mitigations"},
        {"review_entropy_initialization_diagnostics_and_healthtest_policy","security.audit.recommendation.kernel_entropy"},
        {"review_core_dump_exposure_retention_and_compression_policy","security.audit.recommendation.kernel_core_dumps"},
        {"review_process_and_file_limits_for_capacity_and_exhaustion_risk_without_blind_tuning","security.audit.recommendation.kernel_limits"},
        {"review_forwarding_and_redirect_behavior_for_ipv4_and_ipv6_without_changing_live_network_policy","security.audit.recommendation.kernel_forwarding"},
        {"review_tcp_syn_protection_and_refused_packet_behavior_without_blind_tuning","security.audit.recommendation.kernel_tcp"},
        {"review_boot_config_file_ownership_permissions_and_paths","security.audit.recommendation.boot_files"},
        {"review_sysctl_config_file_ownership_permissions_and_paths","security.audit.recommendation.sysctl_files"},
        {"review_mount_flags_against_each_filesystem_role","security.audit.recommendation.mount_flags"},
        {"review_sensitive_path_filesystem_separation_against_capacity_and_recovery_requirements","security.audit.recommendation.mount_separation"},
        {"review_low_capacity_filesystems_and_growth_or_retention_requirements","security.audit.recommendation.storage_capacity"},
        {"review_swap_usage_trends_and_memory_pressure_before_capacity_changes","security.audit.recommendation.swap"},
        {"review_ssh_config_file_ownership_permissions_and_paths","security.audit.recommendation.ssh_config_files"},
        {"review_ssh_config_include_inventory_completeness","security.audit.recommendation.ssh_includes"},
        {"restore_or_configure_the_sshd_pam_service_for_host_policy","security.audit.recommendation.ssh_pam_service"},
        {"review_sshd_pam_path_parent_and_symlink_integrity","security.audit.recommendation.ssh_pam_path"},
        {"review_pam_stack_modules_against_host_authentication_policy","security.audit.recommendation.ssh_pam_stack"},
        {"review_access_lists_for_host_role","security.audit.recommendation.ssh_access_lists"},
        {"consider_allowusers_or_allowgroups_for_restricted_access","security.audit.recommendation.ssh_restrict_users"},
        {"review_legacy_ssh_algorithms_against_client_compatibility","security.audit.recommendation.ssh_algorithms"},
        {"review_sshd_config_permissions_syntax_and_includes","security.audit.recommendation.ssh_syntax"},
        {"review_home_ssh_directory_and_authorized_keys_permissions","security.audit.recommendation.ssh_keys"},
        {"investigate_changes_and_update_baseline_only_after_explicit_review","security.audit.recommendation.integrity_changes"},
        {"investigate_integrity_manifest_or_scan_error","security.audit.recommendation.integrity_error"},
        {"run_airbotz_integrity_init_then_sign_baseline_offline","security.audit.recommendation.integrity_initialize"},
        {"verify_manifest_signature_and_root_owned_public_key_before_audit","security.audit.recommendation.integrity_signature"},
        {"review_critical_directory_ownership_permissions_and_sticky_tmp","security.audit.recommendation.critical_directories"},
        {"review_enabled_services_and_listening_sockets_against_host_role","security.audit.recommendation.services_exposure"},
        {"review_auditd_enable_audit_control_fields_and_audit_directory_permissions","security.audit.recommendation.auditd_configuration"},
        {"bsm_is_not_active_review_whether_auditd_should_be_enabled_for_host_role","security.audit.recommendation.auditd_enable"},
        {"review_whether_pf_should_be_enabled_for_this_host_role","security.audit.recommendation.pf_enable"},
        {"review_exposure_of_inbound_ssh_services_and_management_source_restrictions","security.audit.recommendation.pf_ssh_exposure"},
        {"review_pf_rule_inventory_against_intended_host_policy","security.audit.recommendation.pf_policy"},
        {"review_each_suid_sgid_binary_for_necessity_and_package_ownership","security.audit.recommendation.suid_sgid"},
        {"review_extended_acls_and_sensitive_file_access_in_host_context","security.audit.recommendation.sensitive_acls"},
        {"review_file_flags_and_unsafe_sensitive_paths_in_host_context","security.audit.recommendation.sensitive_flags"},
        {"review_ssh_host_key_ownership_permissions_and_path_safety","security.audit.recommendation.ssh_host_keys"},
        {"run_audit_with_root_privileges","security.audit.recommendation.root_privilege"},
        {"review_airbotz_installation_directory_ownership_permissions_and_paths","security.audit.recommendation.airbotz_directories"},
        {"review_airbotz_installation_file_ownership_and_permissions","security.audit.recommendation.airbotz_files"},
        {"review_configured_airbotz_log_path_type_owner_and_permissions","security.audit.recommendation.airbotz_log"},
        {"review_configured_ipc_socket_and_lock_metadata","security.audit.recommendation.airbotz_ipc"},
        {"review_console_root_login_in_context_of_physical_access_controls","security.audit.recommendation.console_root"},
        {"review_ttys_policy_database_access_and_parse_errors","security.audit.recommendation.ttys_errors"},
        {"review_ssh_tcp_agent_x11_and_stream_local_forwarding_gateway_ports_user_environment_user_rc_tunneling_strict_modes_idle_session_timeouts_verbose_authentication_logging_and_client_environment_forwarding_auth_info_exposure_and_tcp_and_reverse_tunnel_destinations_and_global_forwarding_policy_against_host_role","security.audit.recommendation.ssh_forwarding"},
        {"review_sensitive_file_hard_link_counts_and_paths_in_host_context","security.audit.recommendation.hardlinks"},
        {"review_sensitive_path_indirection_and_object_types","security.audit.recommendation.sensitive_paths"},
        {"review_loaded_kernel_modules_and_their_origin_outside_this_aggregate_inventory","security.audit.recommendation.kernel_modules"},
        {"review_kernel_linker_inventory_access_and_runtime_changes","security.audit.recommendation.kernel_modules_error"},
        {"review_local_pkg_database_and_package_manager_health","security.audit.recommendation.pkg_health"},
        {"review_each_advisory_and_update_affected_packages_from_trusted_repositories","security.audit.recommendation.pkg_advisories"},
        {"review_broad_outbound_pass_rules_against_host_egress_policy","security.audit.recommendation.pf_egress"},
        {"remove_secure_flag_from_enabled_network_or_dialup_terminals_and_use_controlled_administration","security.audit.recommendation.remote_tty_root"},
        {"review_profile_change_before_explicit_baseline_update","security.audit.recommendation.integrity_profile"},
        {"review_bsm_event_selection_and_trail_retention_for_host_role","security.audit.recommendation.bsm_events"},
        {"review_auditd_process_kernel_condition_and_audit_trail_directory_permissions_and_retention","security.audit.recommendation.bsm_runtime"},
        {"review_capacity_trends_and_treat_the_5pct_threshold_as_a_heuristic","security.audit.recommendation.storage_capacity_trend"},
        {"review_effective_process_visibility_and_debug_controls_in_host_context","security.audit.recommendation.process_visibility"},
        {"review_icmp_redirect_handling_and_reply_exposure_without_blind_tuning","security.audit.recommendation.icmp_policy"},
        {"review_entropy_initialization_diagnostics_and_healthtest_policy","security.audit.recommendation.entropy_health"},
        {"review_rule_references_to_undeclared_pf_tables","security.audit.recommendation.pf_tables"},
        {"review_sensitive_file_acl_support_and_access_policy","security.audit.recommendation.acl_policy"},
        {"review_sensitive_file_hard_link_inventory_in_host_context","security.audit.recommendation.hardlink_inventory"},
        {"review_sensitive_path_symlink_inventory_in_host_context","security.audit.recommendation.symlink_inventory"},
        {"review_tcp_syn_protection_and_refused_packet_behavior_without_blind_tuning","security.audit.recommendation.tcp_syn"},
        {"review_whether_sensitive_files_need_explicit_protection_flags","security.audit.recommendation.file_flags"},
        {"run_airbotz_integrity_init_after_reviewing_host_profile","security.audit.recommendation.integrity_init_review"},
        {"review_pfctl_info_output_and_supported_freebsd_version","security.audit.recommendation.pf_version"},
        {"verify_pfctl_access_and_supported_freebsd_output_before_reviewing_rules","security.audit.recommendation.pf_access"},
        {"review_service_inventory_sources_and_command_availability","security.audit.recommendation.service_inventory"},
        {"confirm_superuser_policy_through_kernel_and_jail_configuration","security.audit.recommendation.superuser_policy"},
        {"prioritize_affected_packages_and_validate_exposure_and_mitigations","security.audit.recommendation.kev_prioritize"},
        {"refresh_cisa_kev_catalog","security.audit.recommendation.kev_refresh"},
        {"refresh_cisa_kev_catalog_from_official_feed","security.audit.recommendation.kev_refresh_invalid"},
        {"resolve_sys_pkg_002_before_kev_comparison","security.audit.recommendation.kev_package_inventory"},
        {"retry_local_pkg_audit_and_check_package_manager_health","security.audit.recommendation.pkg_audit_retry"},
        {"review_bsm_event_selection_and_retention_for_host_role","security.audit.recommendation.bsm_retention"},
        {"review_and_correct_sshd_pam_service_file_manually","security.audit.recommendation.pam_service_file"},
        {"review_pam_requirement_against_host_authentication_design","security.audit.recommendation.pam_design"},
        {"review_pkg_checksum_diagnostics_and_verify_changes_against_trusted_package_sources","security.audit.recommendation.pkg_checksums"},
        {"review_root_owned_private_integrity_state_directory","security.audit.recommendation.integrity_state_dir"},
        {"review_truncated_package_cve_inventory","security.audit.recommendation.kev_truncated"},
        {"review_truncated_pkg_audit_output","security.audit.recommendation.pkg_audit_truncated"},
        {"review_unparsed_pkg_audit_findings","security.audit.recommendation.pkg_audit_unparsed"},
        {"run_sudo_airbotz_audit_refresh_kev","security.audit.recommendation.kev_refresh_command"},
        {"verify_procstat_and_audit_control_access_before_reviewing_bsm_runtime","security.audit.recommendation.bsm_access"},
        {"review_airbotz_directory_metadata_errors","security.audit.recommendation.airbotz_dir_errors"},
        {"review_airbotz_installation_metadata_errors","security.audit.recommendation.airbotz_file_errors"},
        {"review_airbotz_ipc_metadata_in_host_context","security.audit.recommendation.airbotz_ipc_context"},
        {"review_authorized_keys_inventory_errors","security.audit.recommendation.authorized_keys_errors"},
        {"review_boot_config_metadata_inventory_errors","security.audit.recommendation.boot_config_errors"},
        {"review_console_tty_policy_inventory_errors","security.audit.recommendation.console_tty_errors"},
        {"review_critical_directory_metadata_errors","security.audit.recommendation.critical_dir_errors"},
        {"review_identity_file_metadata_errors","security.audit.recommendation.identity_file_errors"},
        {"review_incomplete_suid_sgid_inventory","security.audit.recommendation.suid_inventory_errors"},
        {"review_ssh_host_key_metadata_inventory_in_host_context","security.audit.recommendation.ssh_host_key_context"},
        {"review_sysctl_config_metadata_inventory_errors","security.audit.recommendation.sysctl_config_errors"},
        {"review_forced_command_and_environment_options","security.audit.recommendation.ssh_forced_command"},
        {"review_each_reported_effective_parameter_and_apply_changes_manually_then_rerun_audit","security.audit.recommendation.samba_policy"},
        {"no_change_required_for_assessed_global_authentication_and_protocol_policy","security.audit.value.no_recommendation"}
    };
    if(code.isEmpty()||code=="none")
        return uiText("security.audit.value.no_recommendation");
    const auto it=keys.constFind(code);
    return it==keys.cend()?code:uiText(it.value());
}

static bool loadUiTranslations(const QString &language) {
    const QStringList supported={"es","en","et","nl","fr","pt","zh","hi","ru","ar"};
    const QString lang=supported.contains(language)?language:"es";
    const QStringList candidates={
        QCoreApplication::applicationDirPath()+"/src/gui/translations/"+lang+".json",
        QCoreApplication::applicationDirPath()+"/translations/"+lang+".json",
        QDir::currentPath()+"/src/gui/translations/"+lang+".json",
        QStringLiteral("/usr/local/share/airbotz/translations/")+lang+".json"
    };
    for(const QString &path:candidates) {
        QFile file(path);
        if(!file.open(QIODevice::ReadOnly)) continue;
        QJsonParseError error{};
        const QJsonDocument document=QJsonDocument::fromJson(file.readAll(),&error);
        if(error.error!=QJsonParseError::NoError || !document.isObject()) continue;
        QHash<QString,QString> loaded;
        const QJsonObject object=document.object();
        for(auto it=object.begin();it!=object.end();++it)
            if(it.value().isString()) loaded.insert(it.key(),it.value().toString());
        if(loaded.isEmpty()) continue;
        gUiTranslations=std::move(loaded);
        gUiLanguage=lang;
        return true;
    }
    return false;
}

static QLabel *label(const QString &s, const QString &style = QString()) {
    auto *w = new QLabel(s);
    if (!style.isEmpty()) w->setStyleSheet(style);
    return w;
}
static QIcon tabIcon(QStyle::StandardPixmap standardPixmap, const QColor &color) {
    QPixmap pixmap(18,18);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    QApplication::style()->standardIcon(standardPixmap).paint(&painter,pixmap.rect());
    painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
    painter.fillRect(pixmap.rect(),color);
    painter.end();
    return QIcon(pixmap);
}
static QString reputationRemoteIp(const QString &endpoint) {
    const QString value=endpoint.trimmed();
    if(value.isEmpty() || value=="*:*" || value=="-") return {};
    QString host;
    if(value.startsWith('[')) {
        const int closing=value.indexOf(']');
        if(closing<=1) return {};
        host=value.mid(1,closing-1);
    } else {
        const int colon=value.lastIndexOf(':');
        host=colon>0?value.left(colon):value;
    }
    QHostAddress address;
    if(!address.setAddress(host)) return {};
    return address.toString();
}
static bool reputationPublicIp(const QString &value) {
    QHostAddress address;
    if(!address.setAddress(value) || address.isNull() ||
       address.isLoopback() || address.isMulticast() || address.isLinkLocal())
        return false;
    if(address.protocol()==QAbstractSocket::IPv4Protocol) {
        const quint32 ip=address.toIPv4Address();
        const quint32 first=ip>>24;
        const quint32 second=(ip>>16)&0xffU;
        const quint32 third=(ip>>8)&0xffU;
        if(first==0 || first==10 || first==127 || first>=224 ||
           (first==100 && second>=64 && second<=127) ||
           (first==169 && second==254) ||
           (first==172 && second>=16 && second<=31) ||
           (first==192 && second==168) ||
           (first==192 && second==0 && third==0) ||
           (first==192 && second==0 && third==2) ||
           (first==198 && (second==18 || second==19)) ||
           (first==198 && second==51 && third==100) ||
           (first==203 && second==0 && third==113))
            return false;
        return true;
    }
    const Q_IPV6ADDR bytes=address.toIPv6Address();
    if((bytes[0]&0xe0U)!=0x20U) return false;
    if(bytes[0]==0x20 && bytes[1]==0x01 &&
       bytes[2]==0x0d && bytes[3]==0xb8) return false;
    return true;
}
static QFrame *panel() {
    auto *f = new QFrame;
    f->setObjectName("panel");
    f->setFrameShape(QFrame::NoFrame);
    return f;
}
static QPushButton *navButton(const QString &text, bool active = false) {
    auto *b = new QPushButton(text);
    b->setCheckable(true);
    b->setChecked(active);
    b->setCursor(Qt::PointingHandCursor);
    b->setProperty("nav", true);
    return b;
}
class ResponsiveCleanupGrid final : public QWidget {
    QGridLayout *grid_ = nullptr;
    QVector<QWidget*> cards_;
    int columns_ = 0;

    void reflow() {
        const int nextColumns = width() >= 760 ? 2 : 1;
        if(nextColumns == columns_ && !cards_.isEmpty()) return;
        columns_ = nextColumns;
        while(QLayoutItem *item = grid_->takeAt(0)) {
            delete item;
        }
        for(int i=0;i<cards_.size();++i)
            grid_->addWidget(cards_.at(i),i/columns_,i%columns_,Qt::AlignTop);
        grid_->setColumnStretch(0,1);
        if(columns_==2) grid_->setColumnStretch(1,1);
        grid_->setRowStretch((cards_.size()+columns_-1)/columns_,1);
    }

public:
    explicit ResponsiveCleanupGrid(QWidget *parent=nullptr) : QWidget(parent) {
        grid_=new QGridLayout(this);
        grid_->setContentsMargins(0,0,2,0);
        grid_->setHorizontalSpacing(10);
        grid_->setVerticalSpacing(10);
    }

    void addCard(QWidget *card) {
        cards_.append(card);
        reflow();
    }

protected:
    void resizeEvent(QResizeEvent *event) override {
        QWidget::resizeEvent(event);
        reflow();
    }
};
class AirBotzDashboard final : public QMainWindow {
    enum PageIndex { PageHome=0, PageNetworkFirewall=1, PageSecurity=2, PageProtection=3, PageServices=4, PageLogs=5, PageSettings=6 };
    QStackedWidget *pages{};
    QString baseStyleSheet;
    QGraphicsOpacityEffect *themeOpacityEffect{};
    QPropertyAnimation *themeOpacityAnimation{};
    bool themePreviewInitialized=false;
    QTabWidget *networkFirewallTabs{}, *securityTabs{}, *servicesTabs{}, *protectionTabs{};
    QList<QPushButton*> nav;
    QLabel *pageTitle{};
    QLabel *networkContextValue{}, *networkContextBody{}, *networkGatewayValue{};
    QLabel *networkPacketsValue{}, *networkOnlineValue{}, *networkOfflineValue{}, *networkIpRecordsValue{};
    QLabel *networkFindingsValue{}, *networkKernelValue{}, *networkReadErrorsValue{};
    QLabel *networkLanSummary{}, *networkLanHint{}, *networkPageLabel{};
    QLabel *daemonStateLabel{};
    QTableWidget *networkLanTable{}, *networkHistoryTable{}, *networkConnectionsTable{}, *networkInterfacesTable{};
    QLineEdit *ipLookupInput{};
    QPushButton *ipLookupButton{};
    QLabel *ipLookupStatus{}, *ipLookupAddress{}, *ipLookupGeo{}, *ipLookupNetworkInfo{}, *ipLookupRdap{}, *ipLookupPtr{}, *ipLookupWhois{}, *ipLookupAbuseIpdb{}, *ipLookupSpamhaus{}, *ipLookupSpamcop{}, *ipLookupDronebl{}, *ipLookupPsbl{}, *ipLookupUceprotect{}, *ipLookupTor{}, *ipLookupMultiSource{};
    QTableWidget *ipLookupResultsTable{};
    QNetworkAccessManager *ipLookupNetworkAccess{};
    quint64 ipLookupGeneration=0;
    QLabel *ipLookupCountValue{};
    int ipLookupCount=0;
    QMap<QString,QStringList> reputationPeerData;
    QMap<QString,QDateTime> reputationPeerFirstSeen;
    QMap<QString,QDateTime> reputationPeerLastSeen;
    QMap<QString,QString> spamcopPeerSummary, droneblPeerSummary, psblPeerSummary, uceprotectPeerSummary;
    QLineEdit *networkLanSearch{};
    QComboBox *networkLanStateFilter{};
    QComboBox *networkLanClassFilter{};
    QTimer *networkLanFilterTimer{};
    QLabel *networkConnectionsStatus{}, *networkInterfacesStatus{};
    bool networkConnectionsQueryActive=false;
    QDialog *networkHistoryDialog{}, *feedAdminDialog{};
    QPushButton *feedAdminRefreshButton{};
    QLabel *networkHistoryStatus{}, *networkHistoryPageLabel{};
    QPushButton *networkPrevious{}, *networkNext{}, *networkHistoryButton{};
    QPushButton *historyPrevious{}, *historyNext{};
    QTimer *networkRefreshTimer{};
    QString selectedNetworkMac;
    size_t networkLanOffset=0, networkLanTotal=0;
    size_t networkHistoryOffset=0, networkHistoryTotal=0;
    QTableWidget *auditTable{};
    QLabel *auditTotalValue{}, *auditPassValue{}, *auditWarnValue{}, *auditErrorValue{}, *auditInfoValue{}, *auditSkipValue{};
    QLabel *auditPageLabel{}, *auditStateLabel{};
    QLabel *auditDetailTitle{}, *auditDetailStatus{}, *auditDetailSummary{};
    QLabel *auditDetailEvidence{}, *auditDetailRecommendation{}, *auditDetailMeta{};
    QLineEdit *auditSearch{};
    QComboBox *auditFilter{};
    QPushButton *auditPrevious{}, *auditNext{}, *auditReload{};
    QList<QStringList> auditRows;
    QList<int> auditFilteredRows;
    size_t auditOffset=0, auditTotal=0;
    quint64 auditGeneration=0;
    QLabel *vulnPackagesValue{}, *vulnCvesValue{}, *vulnKevValue{}, *vulnEpssValue{};
    QLabel *vulnStateLabel{}, *vulnPageLabel{};
    QTableWidget *vulnTable{};
    QLineEdit *vulnSearch{};
    QComboBox *vulnFilter{};
    QPushButton *vulnPrevious{}, *vulnNext{}, *vulnReload{};
    QLabel *vulnDetailCve{}, *vulnDetailPriority{}, *vulnDetailPackage{};
    QLabel *vulnDetailDescription{}, *vulnDetailSource{}, *vulnDetailInterpretation{};
    QList<QStringList> vulnRows, vulnAllRows, vulnFilteredRows;
    size_t vulnOffset=0, vulnTotal=0, vulnSourceTotal=0;
    quint64 vulnGeneration=0;
    QLabel *integrityStateLabel{}, *integrityEntriesValue{}, *integrityFilesValue{};
    QLabel *integrityDirectoriesValue{}, *integritySymlinksValue{}, *integrityOtherValue{};
    QTableWidget *integrityChangesTable{};
    QLabel *integrityVerifySummary{};
    QLabel *firewallStateValue{}, *firewallTempValue{}, *firewallPermValue{};
    QLabel *firewallStatusHint{};
    QLabel *firewallRulesStatus{}, *firewallRulesPageLabel{};
    QTableWidget *firewallRulesTable{};
    QPushButton *firewallRulesPrevious{}, *firewallRulesNext{};
    size_t firewallRulesOffset=0, firewallRulesTotal=0;
    QTimer *firewallRefreshTimer{};
    QLabel *servicesStatusLabel{}, *servicesBannerText{}, *servicesInventoryCount{}, *servicesInventoryNote{};
    QLabel *servicesMetricValues[4]{}, *servicesMetricHints[4]{};
    QLabel *servicesStateValues[3]{}, *servicesStartupValues[3]{};
    QProgressBar *servicesStateBars[3]{}, *servicesStartupBars[3]{};
    QTableWidget *servicesTable{};
    QLineEdit *servicesSearch{};
    QComboBox *servicesStateFilter{}, *servicesStartupFilter{}, *servicesOriginFilter{};
    QLabel *servicesResourceChartNames[5]{}, *servicesResourceListNames[5]{}, *servicesResourceListValues[5]{}, *servicesResourceNote{};
    QProgressBar *servicesResourceBars[5]{};
    QTimer *servicesRefreshTimer{};
    QTableWidget *servicesActivityTable{}, *servicesActivityCurrentTable{};
    QTableWidget *protectionBrowserTable{}, *protectionBrowserProfilesTable{}, *protectionBrowserExtensionsTable{};
    QTreeWidget *servicesDependenciesTree{};
    QLineEdit *servicesDependenciesSearch{};
    QComboBox *servicesDependenciesOriginFilter{};
    QPushButton *servicesDependenciesExpandToggle{};
    QListWidget *logsSourceList{};
    QLabel *logsOriginBadge{}, *logsSelectedName{}, *logsSelectedPath{}, *logsSelectedInfo{}, *logsCatalogStatus{};
    QList<QFileInfo> logsSources;
    QLabel *servicesActivityCurrentSummary{}, *servicesActivitySummary{}, *servicesActivityStarts{}, *servicesActivityStops{}, *servicesActivityChanges{};
    quint64 integrityGeneration=0;
    QLabel *summaryDevicesValue{}, *summaryDevicesHint{};
    QLabel *summaryPacketsValue{}, *summaryPacketsHint{};
    QLabel *summaryAuditValue{}, *summaryAuditHint{};
    QLabel *summaryCvesValue{}, *summaryCvesHint{};
    QLabel *summaryDaemonStatus{}, *summaryCaptureStatus{}, *summaryAuditStatus{};
    QLabel *summaryVulnStatus{}, *summaryIntegrityStatus{}, *summarySshStatus{};
    QLabel *summaryPfStatus{}, *summaryGatewayStatus{};
    QLabel *summaryAttentionText{}, *summaryUpdatedLabel{};
    QLabel *summaryNetworkDetail{}, *summaryAuditDetail{}, *summaryVulnDetail{};
    QLabel *summaryProtectionDetail{}, *summaryIntegrityDetail{}, *summaryCaptureDetail{};
    QPushButton *summaryReloadButton{};
    QString summaryCaptureState, summarySshSourceState, summaryPfState, summaryGatewayState;
    bool summarySshPartial=false;
    qulonglong summaryAuditReviewCount=0, summaryKevCount=0;
    qulonglong summaryEpssPriorityCount=0;
    qulonglong summaryIntegrityChanges=0, summaryNetworkFindings=0;
    qulonglong summarySshDetections=0;
    bool summaryDaemonAvailable=false, summaryAuditAvailable=false;
    bool summaryVulnAvailable=false, summaryIntegrityBaselineAvailable=false;
    bool summaryIntegrityVerified=false;
    quint64 summaryGeneration=0;
    QWidget *dashboardPage() {
        auto *page = new QWidget;
        auto *v = new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0);
        v->setSpacing(10);

        auto *stats = new QGridLayout;
        stats->setSpacing(10);
        auto addMetric = [&](const QString &name, QLabel **value, QLabel **hint,
                             const QString &accent) {
            auto *card = panel();
            auto *box = new QVBoxLayout(card);
            box->setContentsMargins(14,10,14,9);
            box->setSpacing(3);
            auto *head = new QHBoxLayout;
            head->addWidget(label(name,"color:#68758a;font-size:10px;font-weight:750;"));
            head->addStretch();
            head->addWidget(label("●",QString("color:%1;font-size:10px;").arg(accent)));
            box->addLayout(head);
            *value = label("—","color:#172338;font-size:24px;font-weight:750;");
            *hint = label(uiText("home.waiting_data"),"color:#8491a5;font-size:10px;");
            (*hint)->setWordWrap(true);
            box->addWidget(*value);
            box->addWidget(*hint);
            card->setMinimumHeight(82);
            return card;
        };
        stats->addWidget(addMetric(uiText("home.devices_observed"),
            &summaryDevicesValue,&summaryDevicesHint,"#16a34a"),0,0);
        stats->addWidget(addMetric(uiText("home.packets_observed"),
            &summaryPacketsValue,&summaryPacketsHint,"#2563eb"),0,1);
        stats->addWidget(addMetric(uiText("home.audit_review"),
            &summaryAuditValue,&summaryAuditHint,"#d97706"),0,2);
        stats->addWidget(addMetric(uiText("home.affected_cves"),
            &summaryCvesValue,&summaryCvesHint,"#dc2626"),0,3);
        v->addLayout(stats);

        auto addInfoPanel = [&](const QString &heading, QLabel **target) {
            auto *card=panel();
            auto *box=new QVBoxLayout(card);
            box->setContentsMargins(14,11,14,11);
            box->setSpacing(8);
            box->addWidget(label(heading,"font-size:13px;font-weight:750;color:#172338;"));
            *target=label(uiText("home.querying_local"),"font-size:11px;color:#536176;");
            (*target)->setWordWrap(true);
            (*target)->setAlignment(Qt::AlignTop|Qt::AlignLeft);
            box->addWidget(*target,1);
            return card;
        };
        auto *details=new QGridLayout;
        details->setSpacing(10);
        details->addWidget(addInfoPanel(uiText("home.network_traffic"),&summaryNetworkDetail),0,0);
        details->addWidget(addInfoPanel(uiText("home.audit_controls"),&summaryAuditDetail),0,1);
        details->addWidget(addInfoPanel(uiText("home.vulnerabilities"),&summaryVulnDetail),0,2);
        details->addWidget(addInfoPanel(uiText("home.protection_ssh_pf"),&summaryProtectionDetail),1,0);
        details->addWidget(addInfoPanel(uiText("home.integrity_baseline"),&summaryIntegrityDetail),1,1);
        details->addWidget(addInfoPanel(uiText("home.capture_status"),&summaryCaptureDetail),1,2);
        v->addLayout(details,1);

        auto *bottom=new QHBoxLayout;
        bottom->setSpacing(10);
        auto *attention=panel();
        auto *av=new QVBoxLayout(attention);
        av->setContentsMargins(14,10,14,10);
        av->setSpacing(6);
        av->addWidget(label(uiText("home.alerts_review"),
            "font-size:12px;font-weight:800;color:#172338;"));
        summaryAttentionText=label(uiText("home.consolidating_reports"),
            "font-size:11px;color:#536176;");
        summaryAttentionText->setWordWrap(true);
        summaryAttentionText->setAlignment(Qt::AlignTop|Qt::AlignLeft);
        av->addWidget(summaryAttentionText,1);
        bottom->addWidget(attention,1);

        auto *health=panel();
        auto *hv=new QVBoxLayout(health);
        hv->setContentsMargins(13,10,13,10);
        hv->setSpacing(5);
        hv->addWidget(label(uiText("home.airbotz_status"),
            "font-size:12px;font-weight:800;color:#172338;"));
        auto statusLine=[&](const QString &name,QLabel **target) {
            auto *row=new QHBoxLayout;
            row->addWidget(label(name,"font-size:10px;color:#64748b;"));
            row->addStretch();
            *target=label(uiText("home.status_querying"),"font-size:10px;font-weight:750;color:#475569;");
            row->addWidget(*target);
            hv->addLayout(row);
        };
        statusLine(uiText("home.daemon_ipc"),&summaryDaemonStatus);
        statusLine(uiText("home.passive_capture"),&summaryCaptureStatus);
        statusLine(uiText("page.security"),&summaryAuditStatus);
        statusLine(uiText("home.vulnerabilities_short"),&summaryVulnStatus);
        statusLine(uiText("home.integrity_short"),&summaryIntegrityStatus);
        statusLine("SSH",&summarySshStatus);
        statusLine("PF",&summaryPfStatus);
        statusLine("Gateway",&summaryGatewayStatus);
        auto *footer=new QHBoxLayout;
        summaryUpdatedLabel=label(uiText("home.last_check_pending"),"font-size:9px;color:#94a3b8;");
        footer->addWidget(summaryUpdatedLabel,1);
        summaryReloadButton=new QPushButton(uiText("home.refresh"));
        summaryReloadButton->setObjectName("quick");
        summaryReloadButton->setCursor(Qt::PointingHandCursor);
        QObject::connect(summaryReloadButton,&QPushButton::clicked,this,[this] {
            refreshDashboardSummary();
        });
        footer->addWidget(summaryReloadButton);
        hv->addLayout(footer);
        bottom->addWidget(health,1);
        v->addLayout(bottom);

        auto *quick=panel();
        auto *qv=new QHBoxLayout(quick);
        qv->setContentsMargins(12,7,12,7);
        qv->setSpacing(8);
        qv->addWidget(label(uiText("home.quick_access"),"font-size:9px;font-weight:800;color:#68758a;"));
        qv->addStretch();
        const QString quickNames[]={uiText("page.network"),uiText("page.security"),uiText("home.vulnerabilities_short"),uiText("home.integrity_short")};
        const int quickPages[]={PageNetworkFirewall,PageSecurity,PageSecurity,PageSecurity};
        const int quickTabs[]={0,0,1,2};
        for(int i=0;i<4;i++) {
            auto *button=new QPushButton(quickNames[i]+"  →");
            button->setObjectName("quick");
            button->setCursor(Qt::PointingHandCursor);
            qv->addWidget(button);
            const int targetPage=quickPages[i], targetTab=quickTabs[i];
            QObject::connect(button,&QPushButton::clicked,this,[this,targetPage,targetTab] {
                navigateToPage(targetPage,targetTab);
            });
        }
        v->addWidget(quick);
        return page;
    }

    void updateDashboardAttention() {
        QStringList items;
        if(summaryAuditReviewCount>0)
            items.append(uiText("home.attention_audit").arg(summaryAuditReviewCount));
        if(summaryKevCount>0)
            items.append(uiText("home.attention_kev").arg(summaryKevCount));
        if(summaryEpssPriorityCount>0)
            items.append(uiText("home.attention_epss").arg(summaryEpssPriorityCount));
        if(summaryIntegrityChanges>0)
            items.append(uiText("home.attention_integrity").arg(summaryIntegrityChanges));
        if(summaryNetworkFindings>0)
            items.append(uiText("home.attention_network").arg(summaryNetworkFindings));
        if(summarySshDetections>0)
            items.append(uiText("home.attention_ssh").arg(summarySshDetections));
        if(summaryCaptureState=="DEGRADED")
            items.append(uiText("home.capture_degraded"));
        else if(summaryCaptureState=="UNAVAILABLE")
            items.append(uiText("home.capture_unavailable"));
        if(summarySshSourceState=="UNAVAILABLE")
            items.append(uiText("home.ssh_source_unavailable"));
        else if(summarySshPartial)
            items.append(uiText("home.ssh_partial"));
        if(items.isEmpty()) {
            const bool complete=summaryDaemonAvailable && summaryAuditAvailable &&
                summaryVulnAvailable && summaryIntegrityBaselineAvailable &&
                summaryIntegrityVerified && summaryCaptureState=="ACTIVE" &&
                summarySshSourceState=="AVAILABLE";
            summaryAttentionText->setText(complete
                ? uiText("home.no_pending")
                : uiText("home.no_findings_caveat"));
        } else {
            summaryAttentionText->setText(items.join("\n"));
        }
    }

    void refreshDashboardSummary() {
        const quint64 generation=++summaryGeneration;
        summaryDaemonAvailable=false;
        summaryAuditAvailable=false;
        summaryVulnAvailable=false;
        summaryIntegrityBaselineAvailable=false;
        summaryIntegrityVerified=false;
        summaryAuditReviewCount=0;
        summaryKevCount=0;
        summaryEpssPriorityCount=0;
        summaryIntegrityChanges=0;
        summaryNetworkFindings=0;
        summarySshDetections=0;
        summaryCaptureState.clear();
        summarySshSourceState.clear();
        summaryPfState.clear();
        summaryGatewayState.clear();
        summarySshPartial=false;
        summaryDevicesValue->setText("—");
        summaryDevicesHint->setText(uiText("home.reading_inventory"));
        summaryPacketsValue->setText("—");
        summaryPacketsHint->setText(uiText("home.reading_capture"));
        summaryAuditValue->setText("—");
        summaryAuditHint->setText(uiText("home.reading_report"));
        summaryCvesValue->setText("—");
        summaryCvesHint->setText(uiText("home.reading_correlation"));
        summaryDaemonStatus->setText(uiText("home.status_querying"));
        summaryCaptureStatus->setText(uiText("home.status_querying"));
        summaryAuditStatus->setText(uiText("home.status_querying"));
        summaryVulnStatus->setText(uiText("home.status_querying"));
        summaryIntegrityStatus->setText(uiText("home.status_querying"));
        summarySshStatus->setText(uiText("home.status_querying"));
        summaryPfStatus->setText(uiText("home.status_querying"));
        summaryGatewayStatus->setText(uiText("home.status_querying"));
        summaryAttentionText->setText(uiText("home.consolidating"));
        summaryNetworkDetail->setText(uiText("home.reading_capture_counters"));
        summaryAuditDetail->setText(uiText("home.reading_audit_results"));
        summaryVulnDetail->setText(uiText("home.reading_vulnerabilities"));
        summaryProtectionDetail->setText(uiText("home.reading_ssh_pf"));
        summaryIntegrityDetail->setText(uiText("home.reading_baseline"));
        summaryCaptureDetail->setText(uiText("home.reading_interfaces_losses"));

        requestIpc("STATUS",[this,generation](const QByteArray &line) {
            if(generation!=summaryGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                summaryDaemonStatus->setText(uiText("home.disconnected"));
                summaryCaptureStatus->setText(uiText("common.unavailable"));
                summaryDevicesHint->setText(uiText("home.daemon_unavailable"));
                summaryPacketsHint->setText(uiText("home.daemon_unavailable"));
                summarySshStatus->setText(uiText("home.no_data"));
                summaryPfStatus->setText(uiText("common.unavailable"));
                summaryGatewayStatus->setText(uiText("common.unavailable"));
                summaryCaptureState="UNAVAILABLE";
                summarySshSourceState="UNAVAILABLE";
                updateDashboardAttention();
                return;
            }
            const auto x=ipcFields(line);
            summaryDaemonAvailable=true;
            const qulonglong packets=x.value("network_packets","0").toULongLong();
            const qulonglong bytes=x.value("network_bytes","0").toULongLong();
            const qulonglong ipv4=x.value("network_ipv4_packets","0").toULongLong();
            const qulonglong ipv6=x.value("network_ipv6_packets","0").toULongLong();
            const qulonglong tcp=x.value("network_tcp_packets","0").toULongLong();
            const qulonglong udp=x.value("network_udp_packets","0").toULongLong();
            const qulonglong kernelReceived=x.value("network_kernel_received","0").toULongLong();
            const qulonglong kernelDropped=x.value("network_kernel_dropped","0").toULongLong();
            const qulonglong readErrors=x.value("network_read_errors","0").toULongLong();
            const qulonglong malformed=x.value("network_malformed_records","0").toULongLong();
            const qulonglong pfTemp=x.value("pf_temp_entries","0").toULongLong();
            const qulonglong pfPerm=x.value("pf_perm_entries","0").toULongLong();
            const QString pfTempDrift=x.value("pf_temp_drift","unavailable");
            const QString pfPermDrift=x.value("pf_perm_drift","unavailable");
            const QString gatewayIp=x.value("arp_gateway_ip","");
            const QString capture=x.value("network_capture","unavailable").toUpper();
            const qulonglong network4=x.value("network_findings_retained","0").toULongLong();
            const qulonglong network6=x.value("ipv6_network_findings_retained","0").toULongLong();
            const qulonglong sshFailures=x.value("ssh_auth_failures","0").toULongLong();
            const qulonglong sshBrute=x.value("ssh_bruteforce_findings","0").toULongLong();
            const qulonglong sshSpray=x.value("ssh_password_spray_findings","0").toULongLong();
            const qulonglong sshInvalid=x.value("ssh_invalid_account_enumeration_findings","0").toULongLong();
            const qulonglong sshSuccess=x.value("ssh_success_after_failure_findings","0").toULongLong();
            summarySshSourceState=x.value("ssh_source","unavailable").toUpper();
            summarySshPartial=x.value("ssh_detection_partial","0")=="1";
            summaryPfState=x.value("pf","not-configured").toUpper();
            summaryGatewayState=x.value("arp_gateway_state","unavailable").toUpper();
            summaryNetworkFindings=network4+network6;
            summarySshDetections=sshBrute+sshSpray+sshInvalid+sshSuccess;
            summaryPacketsValue->setText(QString::number(packets));
            summaryPacketsHint->setText(uiText("home.retained_findings").arg(summaryNetworkFindings));
            summaryNetworkDetail->setText(
                uiText("home.network_detail")
                .arg(QLocale().formattedDataSize(static_cast<qint64>(bytes)))
                .arg(ipv4).arg(ipv6).arg(tcp).arg(udp).arg(kernelReceived)
                .arg(kernelDropped).arg(readErrors).arg(malformed));
            const QString captureStateKey=capture=="ACTIVE"?"active":
                capture=="DEGRADED"?"degraded":capture=="DISABLED"?"disabled":"unavailable";
            const QString sshSourceKey=summarySshSourceState=="AVAILABLE"?"available":
                summarySshSourceState=="PARTIAL"?"partial":"unavailable";
            const QString pfStateKey=summaryPfState=="ENABLED"?"active":
                summaryPfState=="DISABLED"?"disabled":summaryPfState=="NOT-CONFIGURED"?"not_configured":"unavailable";
            summaryCaptureDetail->setText(
                uiText("home.capture_detail")
                .arg(uiText("status."+captureStateKey))
                .arg(x.value("network_interfaces","—"))
                .arg(x.value("network_configured_interfaces","—"))
                .arg(kernelDropped).arg(x.value("network_kernel_stats_errors","—")));
            summaryProtectionDetail->setText(
                uiText("home.protection_detail")
                .arg(sshFailures).arg(summarySshDetections)
                .arg(uiText("home.source_state."+sshSourceKey))
                .arg(summarySshPartial?uiText("home.partial_visibility_suffix"):QString())
                .arg(uiText("home.pf_state."+pfStateKey)).arg(pfTemp).arg(pfPerm)
                .arg(pfTempDrift).arg(pfPermDrift));
            summaryGatewayStatus->setText(gatewayIp.isEmpty()
                ?summaryGatewayState:QString("%1 · %2").arg(summaryGatewayState,gatewayIp));
            summaryCaptureState=capture;
            summaryCaptureStatus->setText(capture=="ACTIVE"?uiText("status.active"):
                capture=="DEGRADED"?uiText("status.degraded"):
                capture=="DISABLED"?uiText("status.disabled"):uiText("status.unavailable"));
            summaryDaemonStatus->setText(uiText("status.connected"));
            summarySshStatus->setText(summarySshSourceState=="AVAILABLE"?
                uiText("home.ssh_status").arg(sshFailures).arg(summarySshDetections)
                    .arg(summarySshPartial?uiText("home.partial_suffix_short"):QString()):
                uiText("home.source_unavailable"));
            summaryPfStatus->setText(summaryPfState=="ENABLED"?uiText("status.active"):
                summaryPfState=="DISABLED"?uiText("status.disabled"):
                summaryPfState=="NOT-CONFIGURED"?uiText("status.not_configured"):uiText("status.unavailable"));
            updateDashboardAttention();
        });

        requestIpc("LAN_PAGE 0",[this,generation](const QByteArray &line) {
            if(generation!=summaryGeneration) return;
            if(!line.startsWith("OK schema=4")) {
                summaryDevicesValue->setText("—");
                summaryDevicesHint->setText(uiText("home.devices_unavailable"));
                return;
            }
            const auto x=ipcFields(line);
            const qulonglong devices=x.value("lan_matched","0").toULongLong();
            const qulonglong online=x.value("lan_online","0").toULongLong();
            const qulonglong offline=x.value("lan_offline","0").toULongLong();
            summaryDevicesValue->setText(QString::number(devices));
            summaryDevicesHint->setText(uiText("home.devices_hint")
                .arg(online).arg(offline));
        });

        requestIpc("AUDIT_PAGE 0 1",[this,generation](const QByteArray &line) {
            if(generation!=summaryGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                summaryAuditStatus->setText(uiText("common.unavailable"));
                summaryAuditValue->setText("—");
                summaryAuditHint->setText(uiText("home.report_read_error"));
                updateDashboardAttention();
                return;
            }
            const auto x=ipcFields(line);
            const QString state=x.value("audit_state","none");
            const qulonglong total=x.value("audit_total","0").toULongLong();
            const qulonglong warn=x.value("audit_warn","0").toULongLong();
            const qulonglong fail=x.value("audit_fail","0").toULongLong();
            const qulonglong error=x.value("audit_error","0").toULongLong();
            const qulonglong info=x.value("audit_info","0").toULongLong();
            summaryAuditReviewCount=warn+fail+error;
            summaryAuditAvailable=state=="complete" && total>0;
            summaryAuditValue->setText(QString::number(summaryAuditReviewCount));
            summaryAuditHint->setText(uiText("home.audit_hint").arg(total).arg(info));
            summaryAuditDetail->setText(
                uiText("home.audit_detail")
                .arg(total).arg(x.value("audit_pass","0")).arg(warn).arg(fail).arg(error).arg(info));
            summaryAuditStatus->setText(state=="complete"?
                uiText("home.audit_complete").arg(total):
                state=="running"?uiText("status.running"):uiText("home.no_report"));
            updateDashboardAttention();
        });

        requestIpc("VULN_PAGE summary 0",[this,generation](const QByteArray &line) {
            if(generation!=summaryGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                summaryVulnStatus->setText(uiText("common.unavailable"));
                summaryCvesValue->setText("—");
                summaryCvesHint->setText(uiText("home.correlation_read_error"));
                updateDashboardAttention();
                return;
            }
            const auto x=ipcFields(line);
            summaryVulnAvailable=x.value("vuln_state")=="available";
            if(!summaryVulnAvailable) {
                summaryVulnStatus->setText(uiText("home.no_report"));
                summaryCvesValue->setText("—");
                summaryCvesHint->setText(uiText("home.no_local_correlation"));
                updateDashboardAttention();
                return;
            }
            const qulonglong cves=x.value("unique_cves","0").toULongLong();
            const qulonglong packages=x.value("unique_packages","0").toULongLong();
            const qulonglong epssElevated=x.value("priority_elevated","0").toULongLong();
            const qulonglong epssModerate=x.value("priority_moderate","0").toULongLong();
            const qulonglong epssPriority=epssElevated+epssModerate;
            summaryEpssPriorityCount=epssPriority;
            summaryKevCount=x.value("priority_known_exploited","0").toULongLong();
            summaryCvesValue->setText(QString::number(cves));
            summaryCvesHint->setText(uiText("home.vulnerability_hint")
                .arg(packages).arg(summaryKevCount).arg(epssPriority));
            summaryVulnStatus->setText(uiText("home.vulnerability_status")
                .arg(summaryKevCount).arg(epssPriority));
            summaryVulnDetail->setText(
                uiText("home.vulnerability_detail")
                .arg(cves).arg(packages).arg(summaryKevCount).arg(epssElevated).arg(epssModerate));

            updateDashboardAttention();
        });

        requestIpc("INTEGRITY_SUMMARY",[this,generation](const QByteArray &line) {
            if(generation!=summaryGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                summaryIntegrityStatus->setText(uiText("common.unavailable"));
                updateDashboardAttention();
                return;
            }
            const auto x=ipcFields(line);
            summaryIntegrityBaselineAvailable=x.value("integrity_state")=="available";
            if(!summaryIntegrityBaselineAvailable) {
                summaryIntegrityStatus->setText(uiText("home.no_baseline"));
                updateDashboardAttention();
                return;
            }
            const qulonglong integrityEntries=x.value("integrity_entries","0").toULongLong();
            summaryIntegrityDetail->setText(
                uiText("home.integrity_detail")
                .arg(integrityEntries).arg(x.value("integrity_files","—"))
                .arg(x.value("integrity_directories","—")).arg(x.value("integrity_symlinks","—"))
                .arg(x.value("integrity_other","—")).arg(x.value("integrity_policy","—"))
                .arg(x.value("integrity_roots","—")));
            summaryIntegrityStatus->setText(uiText("home.integrity_reading")
                .arg(integrityEntries));
            requestIpcStream("INTEGRITY_RESULT",[this,generation,integrityEntries](const QByteArray &report) {
                if(generation!=summaryGeneration) return;
                if(!report.startsWith("OK schema=1 integrity_report=1 ")) {
                    summaryIntegrityVerified=false;
                    summaryIntegrityStatus->setText(uiText("home.integrity_unverified")
                        .arg(integrityEntries));
                    updateDashboardAttention();
                    return;
                }
                const QList<QByteArray> lines=report.split('\n');
                const auto header=ipcFields(lines.value(0));
                bool countOk=false;
                const qulonglong added=header.value("added","0").toULongLong();
                const qulonglong removed=header.value("removed","0").toULongLong();
                const qulonglong modified=header.value("modified","0").toULongLong();
                const int count=header.value("integrity_count","0").toInt(&countOk);
                if(!countOk||count<0||count>100) {
                    summaryIntegrityStatus->setText(uiText("home.invalid_report"));
                    updateDashboardAttention();
                    return;
                }
                summaryIntegrityVerified=true;
                summaryIntegrityChanges=added+removed+modified;
                summaryIntegrityDetail->setText(summaryIntegrityDetail->text().replace(
                    uiText("home.integrity.verifying"),summaryIntegrityChanges==0
                    ?uiText("home.integrity.verified_unchanged")
                    :uiText("home.integrity.verified_changes").arg(summaryIntegrityChanges)));
                summaryIntegrityStatus->setText(summaryIntegrityChanges==0
                    ?uiText("home.integrity.status_clean").arg(integrityEntries)
                    :uiText("home.integrity.status_changes")
                        .arg(summaryIntegrityChanges).arg(integrityEntries));
                updateDashboardAttention();
            },65536);
        });
        summaryUpdatedLabel->setText(uiText("home.check_started")+": "+
            QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss"));
    }

    QWidget *dataPage(const QString &title, const QString &subtitle, const QStringList &headers, const QList<QStringList> &rows) {
        auto *page = new QWidget; auto *v = new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(14);
        auto *intro = panel(); auto *iv = new QVBoxLayout(intro); iv->setContentsMargins(18,16,18,16); iv->setSpacing(5);
        iv->addWidget(label(title, "font-size:17px;font-weight:700;color:#172338;"));
        iv->addWidget(label(subtitle, "font-size:12px;color:#8491a5;"));
        v->addWidget(intro);
        auto *tools = new QHBoxLayout;
        auto *search = new QLineEdit; search->setPlaceholderText(uiText("demo.search")); search->setMaximumWidth(360);
        auto *filter = new QComboBox; filter->addItems({uiText("demo.filter.all"),uiText("demo.filter.active"),uiText("demo.filter.review"),uiText("demo.filter.info")}); filter->setMaximumWidth(190);
        tools->addWidget(search); tools->addWidget(filter); tools->addStretch();
        tools->addWidget(label(QString(uiText("demo.record_count")).arg(rows.size()), "font-size:11px;color:#8491a5;"));
        v->addLayout(tools);
        auto *box = panel(); auto *bv = new QVBoxLayout(box); bv->setContentsMargins(12,12,12,12);
        auto *table = new QTableWidget(rows.size(), headers.size());
        table->setHorizontalHeaderLabels(headers); table->verticalHeader()->hide(); table->setShowGrid(false);
        table->setSelectionBehavior(QAbstractItemView::SelectRows); table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table->verticalHeader()->setDefaultSectionSize(42);
        for(int r=0;r<rows.size();r++) for(int c=0;c<headers.size() && c<rows[r].size();c++) {
            auto *it = new QTableWidgetItem(rows[r][c]); it->setForeground(QColor("#536176")); table->setItem(r,c,it);
        }
        bv->addWidget(table); v->addWidget(box); v->addStretch();
        QObject::connect(search, &QLineEdit::textChanged, table, [table](const QString &s) {
            for(int r=0;r<table->rowCount();r++) {
                bool found = s.isEmpty();
                for(int c=0;c<table->columnCount();c++) if(table->item(r,c) && table->item(r,c)->text().contains(s,Qt::CaseInsensitive)) found=true;
                table->setRowHidden(r,!found);
            }
        });
        return page;
    }

    QWidget *networkPage() {
        auto *page=new QWidget;
        auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(8);
        auto *networkTabs=new QTabWidget(page);
        networkTabs->setDocumentMode(true);
        networkTabs->setAutoFillBackground(true);
        networkTabs->setStyleSheet(R"(
            QTabWidget {
                background:#f4f6fa;
            }
            QTabWidget::pane {
                background:#f4f6fa;
                border:0;
                top:-1px;
            }
            QTabBar {
                background:#f4f6fa;
            }
            QTabBar::tab-bar {
                background:#f4f6fa;
            }
            QTabBar::tab {
                background:#e9eef5;
                color:#536176;
                border:1px solid #dfe6ef;
                border-bottom:0;
                border-top-left-radius:7px;
                border-top-right-radius:7px;
                padding:8px 18px;
                margin-right:4px;
                font-size:11px;
                font-weight:650;
            }
            QTabBar::tab:selected {
                background:#ffffff;
                color:#1d4ed8;
                border-color:#dfe6ef;
            }
            QTabBar::tab:hover:!selected {
                background:#f8fafc;
            }
        )");
        auto *summaryTab=new QWidget(networkTabs);
        auto *summaryLayout=new QVBoxLayout(summaryTab);
        summaryLayout->setContentsMargins(0,8,0,0); summaryLayout->setSpacing(8);
        auto *interfacesTab=new QWidget(networkTabs);
        auto *interfacesLayout=new QVBoxLayout(interfacesTab);
        interfacesLayout->setContentsMargins(0,8,0,0); interfacesLayout->setSpacing(8);
        auto *arpTab=new QWidget(networkTabs);
        auto *arpLayout=new QVBoxLayout(arpTab);
        arpLayout->setContentsMargins(0,8,0,0); arpLayout->setSpacing(8);
        auto *connectionsTab=new QWidget(networkTabs);
        auto *connectionsLayout=new QVBoxLayout(connectionsTab);
        connectionsLayout->setContentsMargins(0,8,0,0); connectionsLayout->setSpacing(8);
        auto addMetric=[&](QHBoxLayout *row,const QString &title,QLabel **value,const QString &hint) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(15,12,15,12); box->setSpacing(6);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            *value=label("—","font-size:17px;font-weight:750;color:#172338;");
            box->addWidget(*value);
            auto *d=label(hint,"font-size:9px;color:#8491a5;"); d->setWordWrap(true); box->addWidget(d);
            if(title==uiText("network.metric.associated")) networkContextBody=d;
            p->setFixedHeight(82); row->addWidget(p,1);
        };
        auto *r1=new QHBoxLayout; r1->setSpacing(8);
        addMetric(r1,uiText("network.metric.associated"),&networkContextValue,uiText("network.hint.associated"));
        addMetric(r1,uiText("network.metric.gateway"),&networkGatewayValue,uiText("network.hint.gateway"));
        addMetric(r1,uiText("network.metric.packets"),&networkPacketsValue,uiText("network.hint.packets"));
        summaryLayout->addLayout(r1);
        auto *r2=new QHBoxLayout; r2->setSpacing(8);
        addMetric(r2,uiText("network.metric.online"),&networkOnlineValue,uiText("network.hint.online"));
        addMetric(r2,uiText("network.metric.offline"),&networkOfflineValue,uiText("network.hint.offline"));
        addMetric(r2,uiText("network.metric.ip_records"),&networkIpRecordsValue,uiText("network.hint.ip_records"));
        summaryLayout->addLayout(r2);
        auto *lan=panel(); auto *lb=new QVBoxLayout(lan);
        lb->setContentsMargins(12,9,12,9); lb->setSpacing(6);
        auto *head=new QHBoxLayout;
        head->addWidget(label(uiText("network.lan.title"),"font-size:14px;font-weight:750;color:#172338;"));
        head->addStretch(); head->addWidget(label(uiText("network.lan.passive_inventory"),"font-size:9px;font-weight:800;color:#64748b;"));
        lb->addLayout(head);
        networkLanSummary=label(uiText("network.lan.waiting"),"font-size:11px;font-weight:650;color:#536176;");
        networkLanHint=label(uiText("network.lan.readonly"),"font-size:9px;color:#8491a5;");
        networkLanHint->setWordWrap(true); lb->addWidget(networkLanSummary); lb->addWidget(networkLanHint);
        auto *filterRow=new QHBoxLayout;
        networkLanSearch=new QLineEdit;
        networkLanSearch->setPlaceholderText(uiText("network.lan.search"));
        networkLanSearch->setClearButtonEnabled(true);
        networkLanStateFilter=new QComboBox;
        networkLanStateFilter->addItem(uiText("network.filter.all_states"),"ALL");
        networkLanStateFilter->addItem(uiText("network.filter.online"),"ONLINE");
        networkLanStateFilter->addItem(uiText("network.filter.offline"),"OFFLINE");
        networkLanClassFilter=new QComboBox;
        networkLanClassFilter->addItem(uiText("network.filter.all_classes"),"ALL");
        networkLanClassFilter->addItem(uiText("network.class.new"),"NEW");
        networkLanClassFilter->addItem(uiText("network.class.known"),"KNOWN");
        networkLanClassFilter->addItem(uiText("network.class.recurrent"),"RECURRENT");
        networkLanClassFilter->addItem(uiText("network.class.reappeared"),"REAPPEARED");
        filterRow->addWidget(networkLanSearch,1);
        filterRow->addWidget(networkLanStateFilter);
        filterRow->addWidget(networkLanClassFilter);
        lb->addLayout(filterRow);
        networkLanFilterTimer=new QTimer(this);
        networkLanFilterTimer->setSingleShot(true);
        networkLanFilterTimer->setInterval(300);
        QObject::connect(networkLanFilterTimer,&QTimer::timeout,this,[this] {
            networkLanOffset=0;
            refreshNetworkLan();
        });
        QObject::connect(networkLanSearch,&QLineEdit::textChanged,this,[this] {
            networkLanFilterTimer->start();
        });
        QObject::connect(networkLanStateFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            networkLanOffset=0;
            refreshNetworkLan();
        });
        QObject::connect(networkLanClassFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            networkLanOffset=0;
            refreshNetworkLan();
        });
        networkLanTable=new QTableWidget(25,7);
        networkLanTable->setHorizontalHeaderLabels({uiText("network.col.mac"),uiText("common.status"),uiText("network.col.classification"),uiText("network.col.latest_ip"),uiText("network.col.ips"),uiText("network.col.reappearances"),uiText("network.col.last_seen")});
        networkLanTable->verticalHeader()->hide(); networkLanTable->setShowGrid(false);
        networkLanTable->setAlternatingRowColors(true); networkLanTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        networkLanTable->setSelectionMode(QAbstractItemView::SingleSelection);
        networkLanTable->setEditTriggers(QAbstractItemView::NoEditTriggers); networkLanTable->setSortingEnabled(false);
        networkLanTable->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkLanTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkLanTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        networkLanTable->verticalHeader()->setDefaultSectionSize(27); networkLanTable->setFixedHeight(25*27+58);
        lb->addWidget(networkLanTable);
        auto *pages=new QHBoxLayout;
        networkPageLabel=label(uiText("common.page_unknown"),"font-size:10px;color:#8491a5;");
        networkPrevious=new QPushButton(uiText("common.previous")); networkNext=new QPushButton(uiText("common.next"));
        networkPrevious->setEnabled(false); networkNext->setEnabled(false);
        pages->addWidget(networkPageLabel); pages->addStretch(); pages->addWidget(networkPrevious); pages->addWidget(networkNext);
        networkHistoryButton=new QPushButton(uiText("network.history.button"));
        networkHistoryButton->setEnabled(false);
        pages->insertWidget(1,networkHistoryButton);
        lb->addLayout(pages); arpLayout->addWidget(lan,1);

        networkHistoryDialog=new QDialog(this);
        networkHistoryDialog->setWindowTitle(uiText("network.history.title"));
        networkHistoryDialog->setModal(true);
        networkHistoryDialog->resize(1080,850);
        auto *historyLayout=new QVBoxLayout(networkHistoryDialog);
        historyLayout->setContentsMargins(14,14,14,14);
        historyLayout->setSpacing(8);
        networkHistoryStatus=label(uiText("network.history.select_mac"),
            "font-size:12px;font-weight:650;color:#334155;");
        historyLayout->addWidget(networkHistoryStatus);
        networkHistoryTable=new QTableWidget(25,10,networkHistoryDialog);
        networkHistoryTable->setHorizontalHeaderLabels({uiText("network.col.interface"),"IPv4",uiText("network.col.first_seen"),
            uiText("network.col.last_seen"),uiText("network.col.observations"),"SSID",uiText("network.col.network"),uiText("network.col.prefix"),uiText("network.col.source"),uiText("network.col.reappearances")});
        networkHistoryTable->verticalHeader()->hide();
        networkHistoryTable->setShowGrid(false);
        networkHistoryTable->setAlternatingRowColors(true);
        networkHistoryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        networkHistoryTable->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkHistoryTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkHistoryTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        networkHistoryTable->verticalHeader()->setDefaultSectionSize(30);
        networkHistoryTable->setFixedHeight(25*27+58);
        historyLayout->addWidget(networkHistoryTable);
        auto *historyControls=new QHBoxLayout;
        historyPrevious=new QPushButton(uiText("common.previous"));
        historyNext=new QPushButton(uiText("common.next"));
        networkHistoryPageLabel=label(uiText("network.history.records_unknown"),"font-size:10px;color:#64748b;");
        auto *historyClose=new QPushButton(uiText("common.close"));
        historyPrevious->setEnabled(false); historyNext->setEnabled(false);
        historyControls->addWidget(historyPrevious);
        historyControls->addWidget(networkHistoryPageLabel);
        historyControls->addStretch();
        historyControls->addWidget(historyNext);
        historyControls->addWidget(historyClose);
        historyLayout->addLayout(historyControls);
        QObject::connect(historyClose,&QPushButton::clicked,networkHistoryDialog,&QDialog::close);
        QObject::connect(networkHistoryButton,&QPushButton::clicked,this,[this] { openNetworkHistory(); });
        QObject::connect(networkLanTable,&QTableWidget::itemSelectionChanged,this,[this] {
            const int row=networkLanTable->currentRow();
            const bool valid=row>=0 && networkLanTable->item(row,0);
            networkHistoryButton->setEnabled(valid);
            if(valid) selectedNetworkMac=networkLanTable->item(row,0)->text();
        });
        QObject::connect(networkLanTable,&QTableWidget::cellDoubleClicked,this,[this](int,int) {
            openNetworkHistory();
        });
        QObject::connect(historyPrevious,&QPushButton::clicked,this,[this] {
            if(networkHistoryOffset>=25) { networkHistoryOffset-=25; refreshNetworkHistory(); }
        });
        QObject::connect(historyNext,&QPushButton::clicked,this,[this] {
            if(networkHistoryOffset+25<networkHistoryTotal) { networkHistoryOffset+=25; refreshNetworkHistory(); }
        });

        auto *connections=panel(); auto *cb=new QVBoxLayout(connections);
        cb->setContentsMargins(12,9,12,9); cb->setSpacing(6);
        auto *connectionHead=new QHBoxLayout;
        connectionHead->addWidget(label(uiText("network.connections.title"),"font-size:14px;font-weight:750;color:#172338;"));
        connectionHead->addStretch();
        connectionHead->addWidget(label(uiText("network.connections.readonly"),"font-size:9px;font-weight:800;color:#64748b;"));
        cb->addLayout(connectionHead);
        networkConnectionsStatus=label(uiText("network.connections.querying"),"font-size:10px;color:#64748b;");
        cb->addWidget(networkConnectionsStatus);
        networkConnectionsTable=new QTableWidget(25,7);
        networkConnectionsTable->setHorizontalHeaderLabels({uiText("network.col.user"),uiText("network.col.process"),"PID",uiText("network.col.protocol"),uiText("network.col.local_endpoint"),uiText("network.col.remote_endpoint"),uiText("common.status")});
        networkConnectionsTable->verticalHeader()->hide();
        networkConnectionsTable->setShowGrid(false);
        networkConnectionsTable->setAlternatingRowColors(true);
        networkConnectionsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        networkConnectionsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        networkConnectionsTable->setSelectionMode(QAbstractItemView::SingleSelection);
        networkConnectionsTable->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        networkConnectionsTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        networkConnectionsTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        networkConnectionsTable->horizontalHeader()->setStretchLastSection(true);
        networkConnectionsTable->verticalHeader()->setDefaultSectionSize(27);
        networkConnectionsTable->setFixedHeight(25*27+58);
        cb->addWidget(networkConnectionsTable);
        auto *connectionLookupHint=label(uiText("network.connections.hint"),
            "font-size:9px;color:#64748b;");
        connectionLookupHint->setWordWrap(true);
        cb->addWidget(connectionLookupHint);
        QObject::connect(networkConnectionsTable,&QTableWidget::cellDoubleClicked,this,
            [this](int row,int) {
                if(!networkConnectionsTable || !ipLookupInput || !ipLookupButton) return;
                auto *remoteItem=networkConnectionsTable->item(row,5);
                if(!remoteItem) return;
                QString endpoint=remoteItem->text().trimmed();
                if(endpoint.isEmpty() || endpoint=="*:*" || endpoint=="-") return;
                QString host;
                if(endpoint.startsWith('[')) {
                    const int closing=endpoint.indexOf(']');
                    if(closing>1) host=endpoint.mid(1,closing-1);
                } else {
                    const int colon=endpoint.lastIndexOf(':');
                    host=colon>0?endpoint.left(colon):endpoint;
                }
                QHostAddress parsed;
                if(!parsed.setAddress(host)) {
                    networkConnectionsStatus->setText(uiText("network.connections.invalid_remote").arg(endpoint));
                    return;
                }
                ipLookupInput->setText(parsed.toString());
                networkConnectionsStatus->setText(uiText("network.connections.selected_remote").arg(parsed.toString()));
                networkFirewallTabs->setCurrentIndex(4);
                ipLookupButton->click();
            });
        connectionsLayout->addWidget(connections,1);

        auto *health=new QHBoxLayout; health->setSpacing(8);
        addMetric(health,uiText("network.metric.findings"),&networkFindingsValue,uiText("network.hint.findings"));
        addMetric(health,uiText("network.metric.kernel_drops"),&networkKernelValue,uiText("network.hint.kernel_drops"));
        addMetric(health,uiText("network.metric.capture_errors"),&networkReadErrorsValue,uiText("network.hint.capture_errors"));
        summaryLayout->addLayout(health);
        auto *summaryNote=label(uiText("network.summary.readonly_note"),"font-size:10px;color:#64748b;");
        summaryNote->setWordWrap(true); summaryLayout->addWidget(summaryNote);
        auto *note=label(uiText("network.lan.state_note"),"font-size:10px;color:#64748b;");
        note->setWordWrap(true); arpLayout->addWidget(note);
        auto *interfacesPanel=panel();
        auto *interfacesPanelLayout=new QVBoxLayout(interfacesPanel);
        interfacesPanelLayout->setContentsMargins(12,10,12,10);
        interfacesPanelLayout->setSpacing(7);
        interfacesPanelLayout->addWidget(label(uiText("network.interfaces.title"),"font-size:14px;font-weight:750;color:#172338;"));
        networkInterfacesStatus=label(uiText("network.interfaces.querying"),"font-size:10px;color:#64748b;");
        networkInterfacesStatus->setWordWrap(true);
        interfacesPanelLayout->addWidget(networkInterfacesStatus);
        networkInterfacesTable=new QTableWidget(0,7);
        networkInterfacesTable->setHorizontalHeaderLabels({uiText("network.col.interface"),uiText("network.col.type"),uiText("common.status"),"MAC","IPv4","IPv6","MTU"});
        networkInterfacesTable->verticalHeader()->hide();
        networkInterfacesTable->setShowGrid(false);
        networkInterfacesTable->setAlternatingRowColors(true);
        networkInterfacesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        networkInterfacesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        networkInterfacesTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        networkInterfacesTable->horizontalHeader()->setStretchLastSection(true);
        networkInterfacesTable->verticalHeader()->setDefaultSectionSize(30);
        networkInterfacesTable->setMinimumHeight(300);
        networkInterfacesTable->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Expanding);
        interfacesPanelLayout->addWidget(networkInterfacesTable,1);
        auto *interfacesNote=label(uiText("network.interfaces.note"),"font-size:10px;color:#64748b;");
        interfacesNote->setWordWrap(true);
        interfacesPanelLayout->addWidget(interfacesNote);
        interfacesLayout->addWidget(interfacesPanel,1);

        networkTabs->addTab(summaryTab,tabIcon(QStyle::SP_ComputerIcon,QColor("#2563eb")),uiText("network.tab.summary"));
        networkTabs->addTab(interfacesTab,tabIcon(QStyle::SP_DriveNetIcon,QColor("#0f766e")),uiText("network.tab.interfaces"));
        networkTabs->addTab(arpTab,tabIcon(QStyle::SP_FileDialogListView,QColor("#15803d")),uiText("network.tab.lan"));
        auto *reputationTab=new QWidget(networkTabs);
        auto *reputationLayout=new QVBoxLayout(reputationTab);
        reputationLayout->setContentsMargins(0,8,0,0);
        reputationLayout->setSpacing(8);

        auto *reputationBanner=panel();
        auto *reputationBannerLayout=new QHBoxLayout(reputationBanner);
        reputationBannerLayout->setContentsMargins(13,9,13,9);
        reputationBannerLayout->addWidget(label(uiText("reputation.banner"),
            "background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;"));
        auto *reputationBannerText=label(
            uiText("reputation.banner_note"),
            "font-size:10px;color:#64748b;");
        reputationBannerText->setWordWrap(true);
        reputationBannerLayout->addWidget(reputationBannerText,1);
        reputationLayout->addWidget(reputationBanner);

        auto *reputationMetrics=new QGridLayout;
        reputationMetrics->setSpacing(8);
        auto addReputationMetric=[&](int column,const QString &title,const QString &value,
                                     const QString &hint,const QString &color) {
            auto *card=panel();
            auto *box=new QVBoxLayout(card);
            box->setContentsMargins(12,9,12,9);
            box->setSpacing(3);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#64748b;"));
            auto *metricValue=label(value,QString("font-size:20px;font-weight:800;color:%1;").arg(color));
            if(column==0) ipLookupCountValue=metricValue;
            box->addWidget(metricValue);
            auto *detail=label(hint,"font-size:9px;color:#8491a5;");
            detail->setWordWrap(true);
            box->addWidget(detail);
            card->setMinimumHeight(78);
            reputationMetrics->addWidget(card,0,column);
        };
        addReputationMetric(0,uiText("reputation.metric.evaluated"),"0",uiText("reputation.metric.session_hint"),"#2563eb");
        addReputationMetric(1,uiText("reputation.metric.dnsbl"),"—",uiText("reputation.metric.pending"),"#dc2626");
        addReputationMetric(2,uiText("reputation.metric.tor"),"—",uiText("reputation.metric.tor_hint"),"#7c3aed");
        addReputationMetric(3,uiText("reputation.metric.i2p"),"—",uiText("reputation.metric.i2p_hint"),"#0f766e");
        reputationLayout->addLayout(reputationMetrics);

        auto *feedPanel=panel();
        auto *feedLayout=new QVBoxLayout(feedPanel);
        feedLayout->setContentsMargins(11,9,11,9);
        feedLayout->setSpacing(5);
        auto *feedHeader=new QHBoxLayout;
        feedHeader->addWidget(label(uiText("reputation.feeds.title"),
            "font-size:10px;font-weight:800;color:#334155;"));
        feedHeader->addStretch();
        auto *feedStatus=label(uiText("reputation.feeds.querying"),
            "font-size:9px;color:#64748b;");
        feedHeader->addWidget(feedStatus);
        auto *feedRefresh=new QPushButton(uiText("common.refresh"));
        feedRefresh->setCursor(Qt::PointingHandCursor);
        feedHeader->addWidget(feedRefresh);
        auto *feedRefreshNow=new QPushButton(uiText("reputation.feeds.refresh_now"));
        feedRefreshNow->setCursor(Qt::PointingHandCursor);
        feedRefreshNow->setToolTip(uiText("reputation.feeds.refresh_tooltip"));
        feedRefreshNow->setEnabled(false);
        feedHeader->addWidget(feedRefreshNow);
        feedLayout->addLayout(feedHeader);
        auto *feedTable=new QTableWidget(0,10);
        feedTable->setHorizontalHeaderLabels({uiText("reputation.col.source"),uiText("reputation.col.approval"),uiText("reputation.col.download"),uiText("reputation.col.reputation"),
            uiText("reputation.col.last_cycle"),uiText("reputation.col.failures"),uiText("reputation.col.last_attempt"),uiText("reputation.col.next_retry"),uiText("reputation.col.last_success"),uiText("reputation.col.snapshot") });
        feedTable->verticalHeader()->hide();
        feedTable->setShowGrid(false);
        feedTable->setAlternatingRowColors(true);
        feedTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        feedTable->setSelectionMode(QAbstractItemView::SingleSelection);
        feedTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        feedTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        feedTable->horizontalHeader()->setStretchLastSection(true);
        feedTable->verticalHeader()->setDefaultSectionSize(27);
        feedTable->setMinimumHeight(72);
        feedLayout->addWidget(feedTable);

        auto translateFeedState=[](const QString &state,const QString &kind) {
            if(kind=="approval") {
                if(state=="REVIEWED") return uiText("reputation.feed.approval.reviewed");
                if(state=="DOWNLOAD_APPROVED") return uiText("reputation.feed.approval.download_approved");
                if(state=="REPUTATION_APPROVED") return uiText("reputation.feed.approval.reputation_approved");
                if(state=="SUSPENDED") return uiText("reputation.feed.approval.suspended");
                if(state=="UNREVIEWED") return uiText("reputation.feed.approval.unreviewed");
            } else if(kind=="cycle") {
                if(state=="SUCCESS") return uiText("reputation.feed.cycle.success");
                if(state=="RETRY") return uiText("reputation.feed.cycle.retry");
                if(state=="BLOCKED") return uiText("reputation.feed.cycle.blocked");
                if(state=="INVALID") return uiText("reputation.feed.cycle.invalid");
                if(state=="NEVER") return uiText("reputation.feed.cycle.never");
            } else if(kind=="snapshot") {
                if(state=="ABSENT") return uiText("reputation.feed.snapshot.absent");
                if(state=="VALID") return uiText("reputation.feed.snapshot.valid");
                if(state=="INVALID") return uiText("reputation.feed.snapshot.invalid");
                if(state=="NOT_AUTHORIZED") return uiText("reputation.feed.snapshot.not_authorized");
            }
            return state;
        };
        auto refreshFeedStatus=[this,feedTable,feedStatus,translateFeedState] {
            feedStatus->setText(uiText("admin.refreshing"));
            requestIpc("IP_REPUTATION_FEEDS_PAGE",
                [feedTable,feedStatus,translateFeedState](const QByteArray &line) {
                    if(!line.startsWith("OK ")) {
                        feedStatus->setText(QString::fromUtf8(line).trimmed());
                        feedTable->setRowCount(0);
                        return;
                    }
                    const auto fields=ipcFields(line);
                    bool countOk=false;
                    const int count=fields.value("feed_count").toInt(&countOk);
                    if(!countOk || count<0 || count>32) {
                        feedStatus->setText(uiText("admin.invalid_ipc"));
                        feedTable->setRowCount(0);
                        return;
                    }
                    feedTable->setRowCount(0);
                    for(int i=0;i<count;i++) {
                        const QString raw=fields.value(QString("feed%1").arg(i));
                        const QStringList values=raw.split(',');
                        if(values.size()!=11) continue;
                        const int row=feedTable->rowCount();
                        feedTable->insertRow(row);
                        auto formatFeedTime=[](const QString &raw) {
                            bool ok=false;
                            const qlonglong timestamp=raw.toLongLong(&ok);
                            return !ok || timestamp<=0?QString("—"):
                                QDateTime::fromSecsSinceEpoch(timestamp).toString("yyyy-MM-dd HH:mm");
                        };
                        const QStringList display={
                            values.at(0),translateFeedState(values.at(1),"approval"),
                            values.at(2)=="1"?uiText("common.yes"):uiText("common.no"),
                            values.at(3)=="1"?uiText("common.yes"):uiText("common.no"),
                            translateFeedState(values.at(4),"cycle"),values.at(5),
                            formatFeedTime(values.at(6)),
                            formatFeedTime(values.at(8)),
                            formatFeedTime(values.at(7)),
                            values.at(9)=="VALID"?
                                QString(uiText("admin.valid_prefixes")).arg(values.at(10)):
                                translateFeedState(values.at(9),"snapshot")
                        };
                        for(int col=0;col<display.size();col++)
                            feedTable->setItem(row,col,new QTableWidgetItem(display.at(col)));
                    }
                    feedStatus->setText(count==0?
                        uiText("admin.no_approved_feeds"):
                        QString(uiText("admin.source_count_readonly")).arg(count));
                },16384);
        };
        QObject::connect(feedRefresh,&QPushButton::clicked,this,refreshFeedStatus);
        QObject::connect(feedTable->selectionModel(),
            &QItemSelectionModel::selectionChanged,this,
            [feedTable,feedRefreshNow] {
                const int row=feedTable->currentRow();
                feedRefreshNow->setEnabled(row>=0 &&
                    feedTable->item(row,0)!=nullptr &&
                    feedTable->item(row,2)!=nullptr &&
                    feedTable->item(row,2)->text()==uiText("common.yes"));
            });
        QObject::connect(feedRefreshNow,&QPushButton::clicked,this,
            [this,feedTable,feedRefreshNow,feedStatus,refreshFeedStatus] {
                const int row=feedTable->currentRow();
                if(row<0 || !feedTable->item(row,0)) {
                    feedStatus->setText(uiText("admin.select_source"));
                    return;
                }
                const QString source=feedTable->item(row,0)->text();
                feedRefreshNow->setEnabled(false);
                feedStatus->setText(QString(uiText("admin.requesting_update")).arg(source));
                requestFeedAdmin(QString("FEED_REFRESH_NOW|%1|v1")
                    .arg(source).toUtf8(),
                    [feedTable,feedRefreshNow,feedStatus,refreshFeedStatus](
                        const QByteArray &line) {
                        feedStatus->setText(QString::fromUtf8(line).trimmed());
                        if(line.startsWith("OK ")) refreshFeedStatus();
                        else {
                            const int row=feedTable->currentRow();
                            feedRefreshNow->setEnabled(row>=0 &&
                                feedTable->item(row,2)!=nullptr &&
                                feedTable->item(row,2)->text()==uiText("common.yes"));
                        }
                    },32768,30000);
            });
        refreshFeedStatus();

        auto *adminPanel=panel();
        auto *adminLayout=new QVBoxLayout(adminPanel);
        adminLayout->setContentsMargins(11,9,11,9);
        adminLayout->setSpacing(6);
        auto *adminHeader=new QHBoxLayout;
        auto *adminStatus=label(uiText("admin.catalog.not_queried"),
            "font-size:9px;color:#64748b;");
        adminHeader->addWidget(adminStatus,1);
        auto *adminRefresh=new QPushButton(uiText("common.refresh"));
        feedAdminRefreshButton=adminRefresh;
        adminHeader->addWidget(adminRefresh);
        adminLayout->addLayout(adminHeader);
        auto *adminTable=new QTableWidget(0,4);
        adminTable->setHorizontalHeaderLabels({uiText("admin.col.source"),uiText("admin.col.review"),uiText("admin.col.download"),uiText("admin.col.reputation")});
        adminTable->verticalHeader()->hide();
        adminTable->setShowGrid(false);
        adminTable->setAlternatingRowColors(true);
        adminTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        adminTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        adminTable->setSelectionMode(QAbstractItemView::SingleSelection);
        adminTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        adminTable->horizontalHeader()->setStretchLastSection(true);
        adminTable->setMinimumHeight(90);
        adminLayout->addWidget(adminTable);

        auto refreshAdminStatus=[this,adminTable,adminStatus,refreshFeedStatus,translateFeedState] {
            adminStatus->setText(uiText("admin.channel.querying"));
            requestFeedAdmin("FEED_ADMIN_STATUS",
                [adminTable,adminStatus,refreshFeedStatus,translateFeedState](const QByteArray &line) {
                    if(!line.startsWith("OK ")) {
                        adminStatus->setText(QString::fromUtf8(line).trimmed());
                        adminTable->setRowCount(0);
                        return;
                    }
                    const auto fields=ipcFields(line);
                    bool countOk=false;
                    const int count=fields.value("feed_count").toInt(&countOk);
                    if(!countOk || count<0 || count>32) {
                        adminStatus->setText(uiText("admin.channel.invalid_response"));
                        adminTable->setRowCount(0);
                        return;
                    }
                    adminTable->setRowCount(0);
                    for(int i=0;i<count;i++) {
                        const QStringList values=fields.value(
                            QString("feed%1").arg(i)).split(',');
                        if(values.size()!=4) continue;
                        const int row=adminTable->rowCount();
                        adminTable->insertRow(row);
                        const QStringList display={values.at(0),translateFeedState(values.at(1),"approval"),
                            values.at(2)=="1"?uiText("common.yes"):uiText("common.no"),
                            values.at(3)=="1"?uiText("common.yes"):uiText("common.no")};
                        for(int col=0;col<display.size();col++)
                            adminTable->setItem(row,col,
                                new QTableWidgetItem(display.at(col)));
                    }
                    adminStatus->setText(uiText("admin.channel.authenticated_count")
                        .arg(count));
                    refreshFeedStatus();
                },16384);
        };

        auto *adminActions=new QHBoxLayout;
        auto *reviewButton=new QPushButton(uiText("admin.action.register_review"));
        auto *approveDownloadButton=new QPushButton(uiText("admin.action.approve_download"));
        auto *approveReputationButton=new QPushButton(uiText("admin.action.approve_reputation"));
        auto *withdrawReputationButton=new QPushButton(uiText("admin.action.withdraw_reputation"));
        auto *withdrawAllButton=new QPushButton(uiText("admin.action.withdraw_permissions"));
        auto *suspendButton=new QPushButton(uiText("admin.action.suspend"));
        adminActions->addWidget(reviewButton);
        adminActions->addWidget(approveDownloadButton);
        adminActions->addWidget(approveReputationButton);
        adminActions->addWidget(withdrawReputationButton);
        adminActions->addWidget(withdrawAllButton);
        adminActions->addWidget(suspendButton);
        adminLayout->addLayout(adminActions);
        adminLayout->addWidget(label(
            uiText("admin.policy_note"),
            "font-size:9px;color:#64748b;"));
        feedAdminDialog=new QDialog(this);
        feedAdminDialog->setWindowTitle(uiText("admin.dialog.title"));
        feedAdminDialog->setModal(true);
        feedAdminDialog->resize(980,620);
        auto *dialogLayout=new QVBoxLayout(feedAdminDialog);
        auto *adminTabs=new QTabWidget(feedAdminDialog);
        adminTabs->setDocumentMode(true);
        adminTabs->addTab(adminPanel,uiText("admin.tab.administration"));
        adminTabs->addTab(feedPanel,uiText("admin.tab.feeds"));
        dialogLayout->addWidget(adminTabs);
        QObject::connect(adminRefresh,&QPushButton::clicked,this,refreshAdminStatus);
        QObject::connect(adminTabs,&QTabWidget::currentChanged,this,
            [feedRefresh](int index) {
                if(index==1) feedRefresh->click();
            });

        auto selectedFeedId=[adminTable]() -> QString {
            const int row=adminTable->currentRow();
            if(row<0 || !adminTable->item(row,0)) return {};
            return adminTable->item(row,0)->text();
        };
        auto sendTransition=[this,selectedFeedId,refreshAdminStatus,adminStatus]
            (const QString &action) {
                const QString source=selectedFeedId();
                if(source.isEmpty()) {
                    adminStatus->setText(uiText("admin.select_source_first"));
                    return;
                }
                requestFeedAdmin(QString("FEED_TRANSITION|%1|%2|v1")
                    .arg(source,action).toUtf8(),
                    [adminStatus,refreshAdminStatus](const QByteArray &line) {
                        adminStatus->setText(QString::fromUtf8(line).trimmed());
                        if(line.startsWith("OK ")) refreshAdminStatus();
                    });
            };
        QObject::connect(approveDownloadButton,&QPushButton::clicked,this,
            [sendTransition] { sendTransition("APPROVE_DOWNLOAD"); });
        QObject::connect(approveReputationButton,&QPushButton::clicked,this,
            [sendTransition] { sendTransition("APPROVE_REPUTATION"); });
        QObject::connect(withdrawReputationButton,&QPushButton::clicked,this,
            [sendTransition] { sendTransition("WITHDRAW_REPUTATION"); });
        QObject::connect(withdrawAllButton,&QPushButton::clicked,this,
            [sendTransition] { sendTransition("WITHDRAW_ALL"); });
        QObject::connect(suspendButton,&QPushButton::clicked,this,
            [sendTransition] { sendTransition("SUSPEND"); });

        QObject::connect(reviewButton,&QPushButton::clicked,this,
            [this,adminTable,adminStatus,refreshAdminStatus] {
                QDialog dialog(this);
                dialog.setWindowTitle(uiText("admin.review.dialog_title"));
                auto *form=new QFormLayout(&dialog);
                auto *source=new QComboBox(&dialog);
                for(int row=0;row<adminTable->rowCount();row++) {
                    if(!adminTable->item(row,0)) continue;
                    if(adminTable->item(row,1) &&
                       adminTable->item(row,1)->text()!="UNREVIEWED" &&
                       adminTable->item(row,1)->text()!="SUSPENDED") continue;
                    source->addItem(adminTable->item(row,0)->text());
                }
                auto addField=[&](const QString &title,const QString &hint) {
                    auto *field=new QLineEdit(&dialog);
                    field->setPlaceholderText(hint);
                    form->addRow(title,field);
                    return field;
                };
                form->addRow(uiText("admin.field.source"),source);
                auto *endpoint=addField(uiText("admin.field.endpoint"),"https://host/path");
                auto *group=addField(uiText("admin.field.independence_group"),"identificador_de_fuente");
                auto *license=addField(uiText("admin.field.license"),"identificador_de_licencia");
                auto *attribution=addField(uiText("admin.field.attribution"),"identificador_de_atribucion");
                auto *reviewer=addField(uiText("admin.field.reviewer"),"identificador_del_revisor");
                auto *evidence=addField(uiText("admin.field.evidence"),"https://host/documentation");
                auto *nextReview=addField(uiText("admin.field.next_review"),uiText("admin.placeholder.future_timestamp"));
                auto *maxBytes=addField(uiText("admin.field.max_bytes"),"16777216");
                auto *maxPrefixes=addField(uiText("admin.field.max_prefixes"),"262144");
                auto *ttl=addField(uiText("admin.field.ttl_seconds"),"86400");
                maxBytes->setText("16777216");
                maxPrefixes->setText("262144");
                ttl->setText("86400");
                nextReview->setText(QString::number(
                    QDateTime::currentSecsSinceEpoch()+30LL*24LL*60LL*60LL));
                auto *buttons=new QDialogButtonBox(
                    QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dialog);
                form->addRow(buttons);
                QObject::connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
                QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
                if(source->count()==0) {
                    QMessageBox::information(this,uiText("admin.review.title"),
                        uiText("admin.review.none_pending"));
                    return;
                }
                for(;;) {
                    if(dialog.exec()!=QDialog::Accepted) return;
                    const QStringList values={source->currentText(),endpoint->text().trimmed(),
                        group->text().trimmed(),license->text().trimmed(),
                        attribution->text().trimmed(),reviewer->text().trimmed(),
                        evidence->text().trimmed(),nextReview->text().trimmed(),
                        maxBytes->text().trimmed(),maxPrefixes->text().trimmed(),
                        ttl->text().trimmed()};
                    const QRegularExpression safe("^[A-Za-z0-9_.:/-]+$");
                    bool valuesValid=true;
                    for(const QString &value:values) {
                        if(value.isEmpty() || !safe.match(value).hasMatch()) {
                            valuesValid=false;
                            break;
                        }
                    }
                    if(!valuesValid) {
                        QMessageBox::warning(this,uiText("admin.review.invalid_title"),
                            uiText("admin.review.invalid_message"));
                        continue;
                    }
                    const QByteArray request=("FEED_REVIEW|"+values.join('|')+"|v1").toUtf8();
                    QEventLoop requestLoop;
                    bool requestFinished=false;
                    bool requestSucceeded=false;
                    requestFeedAdmin(request,[&](const QByteArray &line) {
                        requestFinished=true;
                        requestSucceeded=line.startsWith("OK ");
                        adminStatus->setText(QString::fromUtf8(line).trimmed());
                        if(requestSucceeded) refreshAdminStatus();
                        requestLoop.quit();
                    });
                    requestLoop.exec();
                    if(!requestFinished) {
                        QMessageBox::warning(this,uiText("admin.review.feed_title"),
                            uiText("admin.review.no_daemon_response"));
                        continue;
                    }
                    if(!requestSucceeded) {
                        QMessageBox::warning(this,uiText("admin.review.feed_title"),
                            adminStatus->text()+uiText("admin.review.retry_note"));
                        continue;
                    }
                    break;
                }
            });

        auto *lookupPanel=panel();
        auto *lookupLayout=new QVBoxLayout(lookupPanel);
        lookupLayout->setContentsMargins(12,10,12,10);
        lookupLayout->setSpacing(7);
        auto *lookupHeader=new QHBoxLayout;
        lookupHeader->addWidget(label(uiText("reputation.lookup.title"),
            "font-size:13px;font-weight:800;color:#172338;"));
        lookupHeader->addStretch();
        lookupHeader->addWidget(label(uiText("reputation.lookup.on_demand"),
            "font-size:9px;font-weight:800;color:#64748b;"));
        lookupLayout->addLayout(lookupHeader);
        auto *lookupRow=new QHBoxLayout;
        ipLookupInput=new QLineEdit;
        auto *lookupInput=ipLookupInput;
        lookupInput->setPlaceholderText(uiText("reputation.lookup.placeholder"));
        lookupInput->setClearButtonEnabled(true);
        ipLookupButton=new QPushButton(uiText("reputation.lookup.button"));
        auto *lookupButton=ipLookupButton;
        lookupRow->addWidget(lookupInput,1);
        lookupRow->addWidget(lookupButton);
        lookupLayout->addLayout(lookupRow);
        ipLookupStatus=label(uiText("reputation.lookup.notice"),
            "font-size:9px;color:#8491a5;");
        ipLookupStatus->setWordWrap(true);
        lookupLayout->addWidget(ipLookupStatus);
        reputationLayout->addWidget(lookupPanel);

        auto *reputationBody=new QHBoxLayout;
        reputationBody->setSpacing(8);
        auto *resultsPanel=panel();
        auto *resultsLayout=new QVBoxLayout(resultsPanel);
        resultsLayout->setContentsMargins(11,10,11,10);
        resultsLayout->setSpacing(6);
        resultsLayout->addWidget(label(uiText("reputation.results.title"),
            "font-size:10px;font-weight:800;color:#334155;"));
        auto *reputationTable=new QTableWidget(0,6);
        ipLookupResultsTable=reputationTable;
        reputationTable->setHorizontalHeaderLabels({uiText("reputation.col.ip"),uiText("reputation.col.country"),uiText("reputation.col.asn"),uiText("reputation.col.dnsbl"),uiText("reputation.col.tor_i2p"),uiText("reputation.col.risk")});
        reputationTable->verticalHeader()->hide();
        reputationTable->setShowGrid(false);
        reputationTable->setAlternatingRowColors(true);
        reputationTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        reputationTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        reputationTable->setSelectionMode(QAbstractItemView::SingleSelection);
        reputationTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        reputationTable->verticalHeader()->setDefaultSectionSize(29);
        resultsLayout->addWidget(reputationTable,1);
        reputationBody->addWidget(resultsPanel,3);

        auto *detailPanel=panel();
        detailPanel->setMinimumWidth(245);
        auto *detailLayout=new QVBoxLayout(detailPanel);
        detailLayout->setContentsMargins(12,10,12,10);
        detailLayout->setSpacing(7);
        detailLayout->addWidget(label(uiText("reputation.detail.title"),
            "font-size:10px;font-weight:800;color:#334155;"));
        ipLookupAddress=label(uiText("reputation.detail.no_selection"),
            "font-size:18px;font-weight:800;color:#172338;");
        detailLayout->addWidget(ipLookupAddress);
        ipLookupGeo=label(uiText("reputation.detail.geo_pending"),
            "font-size:10px;color:#64748b;");
        detailLayout->addWidget(ipLookupGeo);
        auto *detailRule=new QFrame;
        detailRule->setFrameShape(QFrame::HLine);
        detailRule->setStyleSheet("color:#e5eaf1;");
        detailLayout->addWidget(detailRule);
        ipLookupNetworkInfo=label(uiText("reputation.detail.network_pending"),"font-size:10px;color:#536176;");
        ipLookupRdap=label(uiText("reputation.detail.rdap_pending"),"font-size:10px;color:#536176;");
        ipLookupPtr=label(uiText("reputation.detail.ptr_pending"),"font-size:10px;color:#536176;");
        ipLookupWhois=label(uiText("reputation.detail.whois_pending"),"font-size:10px;color:#536176;");
        ipLookupAbuseIpdb=label(uiText("reputation.provider.abuseipdb_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupSpamhaus=label(uiText("reputation.spamhaus.paused"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupSpamcop=label(uiText("reputation.provider.spamcop_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupDronebl=label(uiText("reputation.provider.dronebl_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupPsbl=label(uiText("reputation.provider.psbl_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupUceprotect=label(uiText("reputation.provider.uceprotect_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupTor=label(uiText("reputation.provider.tor_idle"),"font-size:10px;color:#536176;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        for(QLabel *field:{ipLookupNetworkInfo,ipLookupRdap,ipLookupPtr,ipLookupWhois,ipLookupAbuseIpdb,ipLookupSpamhaus,ipLookupSpamcop,ipLookupDronebl,ipLookupPsbl,ipLookupUceprotect,ipLookupTor}) {
            field->setWordWrap(true);
            detailLayout->addWidget(field);
        }
        detailLayout->addSpacing(4);
        detailLayout->addWidget(label(uiText("reputation.detail.by_source"),
            "font-size:10px;font-weight:800;color:#334155;"));
        ipLookupMultiSource=label(uiText("reputation.multisource.idle"),
            "font-size:9px;color:#64748b;background:#f8fafc;border:1px solid #edf1f5;border-radius:5px;padding:6px;");
        ipLookupMultiSource->setWordWrap(true);
        detailLayout->addWidget(ipLookupMultiSource);
        detailLayout->addStretch();
        reputationBody->addWidget(detailPanel,1);
        reputationLayout->addLayout(reputationBody,1);
        auto *reputationNote=label(
            uiText("reputation.privacy.explanation"),
            "font-size:9px;color:#64748b;");
        reputationNote->setWordWrap(true);
        reputationLayout->addWidget(reputationNote);

        networkTabs->addTab(connectionsTab,tabIcon(QStyle::SP_BrowserReload,QColor("#7c3aed")),uiText("network.tab.connections"));
        networkTabs->addTab(reputationTab,tabIcon(QStyle::SP_MessageBoxWarning,QColor("#dc2626")),uiText("network.tab.ip_reputation"));
        networkTabs->addTab(firewallPage(),tabIcon(QStyle::SP_MessageBoxWarning,QColor("#c2410c")),"Firewall");
        QObject::connect(ipLookupResultsTable,&QTableWidget::cellDoubleClicked,this,
            [this](int row,int) {
                if(!ipLookupResultsTable || !ipLookupInput || !ipLookupButton) return;
                auto *item=ipLookupResultsTable->item(row,0);
                if(!item) return;
                ipLookupInput->setText(item->text());
                ipLookupButton->click();
            });
        QObject::connect(ipLookupButton,&QPushButton::clicked,this,[this] {
            const QString value=ipLookupInput?ipLookupInput->text().trimmed():QString();
            QHostAddress address;
            if(!address.setAddress(value)) {
                ipLookupStatus->setText(uiText("reputation.error.invalid_ip"));
                return;
            }
            if(!reputationPublicIp(value)) {
                ipLookupStatus->setText(uiText("reputation.error.non_public_ip"));
                return;
            }
            const quint64 generation=++ipLookupGeneration;
            ++ipLookupCount;
            if(ipLookupCountValue) ipLookupCountValue->setText(QString::number(ipLookupCount));
            ipLookupButton->setEnabled(false);
            ipLookupStatus->setText(uiText("reputation.lookup.running"));
            ipLookupAddress->setText(value);
            ipLookupGeo->setText(uiText("reputation.detail.geo_loading"));
            ipLookupNetworkInfo->setText(uiText("reputation.detail.network_loading"));
            ipLookupRdap->setText(uiText("reputation.detail.rdap_loading"));
            ipLookupPtr->setText(uiText("reputation.detail.ptr_loading"));
            ipLookupWhois->setText(uiText("reputation.detail.whois_loading"));
            ipLookupAbuseIpdb->setText(uiText("reputation.abuse.preparing"));
            startAbuseIpdbLookup(value,generation);
            ipLookupSpamhaus->setText(uiText("reputation.spamhaus.paused"));
            ipLookupSpamcop->setText(uiText("reputation.spamcop.preparing"));
            startSpamcopLookup(value,generation);
            ipLookupDronebl->setText(uiText("reputation.dronebl.preparing"));
            startDroneblLookup(value,generation);
            ipLookupPsbl->setText(uiText("reputation.psbl.preparing"));
            startPsblLookup(value,generation);
            ipLookupUceprotect->setText(uiText("reputation.uce.preparing"));
            startUceprotectLookup(value,generation);
            if(ipLookupMultiSource)
                ipLookupMultiSource->setText(uiText("reputation.multisource.collecting"));
            QTimer::singleShot(1000,this,[this,value,generation] {
                pollMultiSourceSummary(value,generation,0);
            });
            ipLookupTor->setText(uiText("reputation.tor.querying"));
            startTorDirectoryLookup(value,generation);
            if(!reputationPeerData.contains(value))
                reputationPeerData.insert(value,{value,uiText("reputation.peer.pending"),uiText("reputation.peer.pending"),uiText("reputation.peer.not_queried"),uiText("reputation.peer.pending"),uiText("reputation.peer.not_evaluated")});
            reputationPeerData[value][1]=uiText("reputation.peer.querying");
            reputationPeerData[value][2]=uiText("reputation.peer.querying");
            rebuildReputationPeerTable();
            if(!ipLookupNetworkAccess) ipLookupNetworkAccess=new QNetworkAccessManager(this);
            auto requestJson=[this,generation,value](const QUrl &url,const QString &kind) {
                QNetworkRequest request(url);
                request.setHeader(QNetworkRequest::UserAgentHeader,"AirBotz/1.0");
                auto *reply=ipLookupNetworkAccess->get(request);
                QObject::connect(reply,&QNetworkReply::finished,this,[this,reply,generation,value,kind] {
                    const QByteArray body=reply->readAll();
                    const auto error=reply->error();
                    reply->deleteLater();
                    if(generation!=ipLookupGeneration) return;
                    if(error!=QNetworkReply::NoError) {
                        if(kind=="geo") {
                            ipLookupGeo->setText(uiText("reputation.geo.error_prefix")+reply->errorString()+")");
                        } else {
                            ipLookupRdap->setText(uiText("reputation.rdap.error_prefix")+reply->errorString()+")");
                        }
                        return;
                    }
                    QJsonParseError parseError;
                    const QJsonDocument doc=QJsonDocument::fromJson(body,&parseError);
                    if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) {
                        if(kind=="geo") ipLookupGeo->setText(uiText("reputation.geo.invalid"));
                        else ipLookupRdap->setText(uiText("reputation.rdap.invalid"));
                        return;
                    }
                    const QJsonObject obj=doc.object();
                    if(kind=="geo") {
                        if(!obj.value("success").toBool(true)) {
                            ipLookupGeo->setText(uiText("reputation.geo.prefix")+obj.value("message").toString(uiText("reputation.common.no_data")));
                            return;
                        }
                        const QString country=obj.value("country").toString();
                        const QString region=obj.value("region").toString();
                        const QString city=obj.value("city").toString();
                        QStringList locationParts;
                        if(!city.isEmpty()) locationParts<<city;
                        if(!region.isEmpty()) locationParts<<region;
                        if(!country.isEmpty()) locationParts<<country;
                        const QString location=locationParts.join(" · ");
                        ipLookupGeo->setText(uiText("reputation.geo.location_prefix")+(location.isEmpty()?QString(uiText("reputation.common.no_data")):location));
                        const QJsonObject connection=obj.value("connection").toObject();
                        const QString asn=connection.value("asn").toVariant().toString();
                        const QString org=connection.value("org").toString();
                        const QString isp=connection.value("isp").toString();
                        const QString type=obj.value("type").toString();
                        ipLookupNetworkInfo->setText(QString(uiText("reputation.geo.network_summary"))
                            .arg(asn.isEmpty()?uiText("reputation.common.no_data"):asn,org.isEmpty()?uiText("reputation.common.no_data"):org,
                                 isp.isEmpty()?uiText("reputation.common.no_data"):isp,type.isEmpty()?uiText("reputation.common.no_data"):type));
                        updateReputationPeerField(value,1,location.isEmpty()?uiText("services.common.no_data"):location);
                        updateReputationPeerField(value,2,asn.isEmpty()?uiText("reputation.geo.asn_unavailable"):("AS"+asn+" · "+(org.isEmpty()?isp:org)));
                    } else {
                        const QString name=obj.value("name").toString();
                        const QString handle=obj.value("handle").toString();
                        const QString country=obj.value("country").toString();
                        const QString start=obj.value("startAddress").toString();
                        const QString end=obj.value("endAddress").toString();
                        QStringList parts;
                        if(!name.isEmpty()) parts<<name;
                        if(!handle.isEmpty()) parts<<handle;
                        if(!country.isEmpty()) parts<<country;
                        if(!start.isEmpty() || !end.isEmpty()) parts<<QString("%1 - %2").arg(start,end);
                        ipLookupRdap->setText(uiText("reputation.rdap.prefix")+(parts.isEmpty()?QString(uiText("reputation.rdap.received")):parts.join(" · ")));
                    }
                });
            };
            requestJson(QUrl("https://ipwho.is/"+value),"geo");
            requestJson(QUrl("https://rdap.org/ip/"+value),"rdap");
            QHostInfo::lookupHost(value,this,[this,generation](const QHostInfo &info) {
                if(generation!=ipLookupGeneration) return;
                const QStringList names=info.hostName().isEmpty()?QStringList():QStringList{info.hostName()};
                ipLookupPtr->setText(info.error()==QHostInfo::NoError && !names.isEmpty()
                    ?uiText("reputation.ptr.prefix")+names.first():uiText("reputation.ptr.no_record"));
            });
            auto *whois=new QProcess(this);
            whois->setProgram("whois");
            whois->setArguments({value});
            QObject::connect(whois,&QProcess::finished,this,[this,whois,generation](int exitCode,QProcess::ExitStatus status) {
                const QString output=QString::fromLocal8Bit(whois->readAllStandardOutput()).simplified();
                const QString errors=QString::fromLocal8Bit(whois->readAllStandardError()).simplified();
                whois->deleteLater();
                if(generation!=ipLookupGeneration) return;
                ipLookupButton->setEnabled(true);
                if(status!=QProcess::NormalExit || exitCode!=0 || output.isEmpty()) {
                    ipLookupWhois->setText(uiText("reputation.whois.failed")+(errors.isEmpty()?QString():(" · "+errors.left(100))));
                    return;
                }
                QStringList selected;
                for(const QString &line:output.split(QRegularExpression("[\\r\\n]+"))) {
                    const QString trimmed=line.trimmed();
                    if(trimmed.startsWith("NetRange:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("CIDR:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("OrgName:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("Organization:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("Country:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("NetName:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("inetnum:",Qt::CaseInsensitive) ||
                       trimmed.startsWith("descr:",Qt::CaseInsensitive))
                        selected<<trimmed;
                    if(selected.size()>=4) break;
                }
                ipLookupWhois->setText(uiText("reputation.whois.prefix")+(selected.isEmpty()?QString(uiText("reputation.whois.received")):selected.join(" · ")));
            });
            QObject::connect(whois,&QProcess::errorOccurred,this,[this,whois,generation](QProcess::ProcessError) {
                if(generation!=ipLookupGeneration) return;
                ipLookupWhois->setText(uiText("reputation.whois.unavailable"));
                ipLookupButton->setEnabled(true);
                whois->deleteLater();
            });
            whois->start();
            QTimer::singleShot(15000,whois,[whois] {
                if(whois->state()!=QProcess::NotRunning) whois->kill();
            });
            ipLookupStatus->setText(uiText("reputation.lookup.privacy_note"));
        });
        networkFirewallTabs=networkTabs;
        v->addWidget(networkTabs,1);
        QObject::connect(networkPrevious,&QPushButton::clicked,this,[this] {
            if(networkLanOffset>=25) { networkLanOffset-=25; refreshNetworkLan(); }
        });
        QObject::connect(networkNext,&QPushButton::clicked,this,[this] {
            if(networkLanOffset+25<networkLanTotal) { networkLanOffset+=25; refreshNetworkLan(); }
        });
        return page;
    }

    static QHash<QString,QString> ipcFields(const QByteArray &line) {
        QHash<QString,QString> out;
        const QStringList fields=QString::fromUtf8(line).split(QLatin1Char(' '),Qt::SkipEmptyParts);
        for(qsizetype i=1;i<fields.size();++i) {
            const qsizetype pos=fields.at(i).indexOf(QLatin1Char('='));
            if(pos>0) out.insert(fields.at(i).left(pos),fields.at(i).mid(pos+1));
        }
        return out;
    }

    void requestIpc(const QByteArray &command,const std::function<void(const QByteArray &)> &done,qsizetype limit=32768) {
        auto *sock=new QLocalSocket(this);
        auto *timer=new QTimer(sock); timer->setSingleShot(true);
        auto data=std::make_shared<QByteArray>();
        auto completed=std::make_shared<bool>(false);
        auto finish=[sock,timer,completed,done](const QByteArray &line) {
            if(*completed) return;
            *completed=true; timer->stop(); done(line);
            sock->disconnectFromServer(); sock->deleteLater();
        };
        QObject::connect(sock,&QLocalSocket::connected,sock,[sock,command] {
            const QByteArray request=command+QByteArray("\n");
            if(sock->write(request)!=request.size()||!sock->flush()) sock->abort();
        });
        QObject::connect(sock,&QLocalSocket::readyRead,sock,[sock,data,completed,finish,limit] {
            if(*completed||!sock->isOpen()) return;
            data->append(sock->readAll());
            if(data->size()>limit) { finish("ERROR oversized IPC response"); sock->abort(); return; }
            const qsizetype newline=data->indexOf('\n');
            if(newline>=0) finish(data->left(newline));
        });
        QObject::connect(sock,&QLocalSocket::errorOccurred,sock,[finish](QLocalSocket::LocalSocketError) {
            finish("ERROR daemon IPC unavailable");
        });
        QObject::connect(timer,&QTimer::timeout,sock,[sock,finish] {
            finish("ERROR daemon IPC timeout"); sock->abort();
        });
        // Startup can issue STATUS, AUDIT_PAGE and VULN_PAGE together.
        // Allow enough time for the daemon to service the initial read-only requests.
        timer->start(10000);
        const QString path=QStringLiteral("/var/run/airbotz-readonly-%1.sock").arg(static_cast<qulonglong>(getuid()));
        sock->connectToServer(path,QIODevice::ReadWrite);
    }

    void requestFeedAdmin(const QByteArray &command,
        const std::function<void(const QByteArray &)> &done,
        qsizetype limit=32768, int timeoutMs=10000) {
        auto *sock=new QLocalSocket(this);
        auto *timer=new QTimer(sock);
        timer->setSingleShot(true);
        auto data=std::make_shared<QByteArray>();
        auto completed=std::make_shared<bool>(false);
        auto finish=[sock,timer,completed,done](const QByteArray &line) {
            if(*completed) return;
            *completed=true;
            timer->stop();
            done(line);
            sock->disconnectFromServer();
            sock->deleteLater();
        };
        QObject::connect(sock,&QLocalSocket::connected,sock,[sock,command] {
            const QByteArray request=command+QByteArray("\n");
            if(sock->write(request)!=request.size() || !sock->flush())
                sock->abort();
        });
        QObject::connect(sock,&QLocalSocket::readyRead,sock,
            [sock,data,completed,finish,limit] {
                if(*completed || !sock->isOpen()) return;
                data->append(sock->readAll());
                if(data->size()>limit) {
                    finish("ERROR oversized admin IPC response");
                    sock->abort();
                    return;
                }
                const qsizetype newline=data->indexOf('\n');
                if(newline>=0) finish(data->left(newline));
            });
        QObject::connect(sock,&QLocalSocket::errorOccurred,sock,
            [sock,data,finish,completed](QLocalSocket::LocalSocketError error) {
                if(error==QLocalSocket::PeerClosedError) {
                    if(!*completed) {
                        data->append(sock->readAll());
                        const qsizetype newline=data->indexOf('\n');
                        if(newline>=0) finish(data->left(newline));
                    }
                    return;
                }
                finish(QByteArray("ERROR conexión administrativa: ")+
                    sock->errorString().toUtf8());
            });
        QObject::connect(sock,&QLocalSocket::disconnected,sock,
            [sock,data,finish,completed] {
                if(*completed) return;
                data->append(sock->readAll());
                const qsizetype newline=data->indexOf('\n');
                if(newline>=0) finish(data->left(newline));
                else finish("ERROR el daemon cerró el canal sin enviar respuesta");
            });
        QObject::connect(timer,&QTimer::timeout,sock,[sock,finish] {
            finish("ERROR feed administration timeout");
            sock->abort();
        });
        timer->start(timeoutMs);
        const QString path=QStringLiteral("/var/run/airbotz-feed-admin-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        sock->connectToServer(path,QIODevice::ReadWrite);
    }

    QString reputationStorePath() const {
        const QString base=QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        return base.isEmpty()?QString():base+QStringLiteral("/ip-reputation.json");
    }

    void saveReputationStore() {
        const QString path=reputationStorePath();
        if(path.isEmpty()) return;
        const QFileInfo info(path);
        if(!QDir().mkpath(info.absolutePath()) ||
           !QFile::setPermissions(info.absolutePath(),
               QFileDevice::ReadOwner|QFileDevice::WriteOwner|QFileDevice::ExeOwner)) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.directory_error"));
            return;
        }
        QJsonArray records;
        for(auto it=reputationPeerData.cbegin();it!=reputationPeerData.cend();++it) {
            QJsonObject record;
            record.insert("ip",it.key());
            QJsonArray columns;
            for(const QString &value:it.value()) columns.append(value);
            record.insert("columns",columns);
            record.insert("first_seen",reputationPeerFirstSeen.value(it.key()).toUTC().toString(Qt::ISODate));
            record.insert("last_seen",reputationPeerLastSeen.value(it.key()).toUTC().toString(Qt::ISODate));
            records.append(record);
        }
        QJsonObject root;
        root.insert("schema",1);
        root.insert("updated_at",QDateTime::currentDateTimeUtc().toString(Qt::ISODate));
        root.insert("records",records);
        QSaveFile file(path);
        if(!file.open(QIODevice::WriteOnly)) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.open_error_prefix")+file.errorString());
            return;
        }
        if(!file.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.permissions_error"));
            file.cancelWriting();
            return;
        }
        const QByteArray data=QJsonDocument(root).toJson(QJsonDocument::Compact);
        if(file.write(data)!=data.size() || !file.commit()) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.save_error_prefix")+file.errorString());
        }
    }

    void loadReputationStore() {
        const QString path=reputationStorePath();
        if(path.isEmpty()) return;
        QFile file(path);
        if(!file.exists()) return;
        if(!file.open(QIODevice::ReadOnly)) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.read_error_prefix")+file.errorString());
            return;
        }
        if(file.size()>4*1024*1024) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.too_large"));
            return;
        }
        QJsonParseError error;
        const QJsonDocument doc=QJsonDocument::fromJson(file.readAll(),&error);
        if(error.error!=QJsonParseError::NoError || !doc.isObject() ||
           doc.object().value("schema").toInt()!=1 ||
           !doc.object().value("records").isArray()) {
            if(ipLookupStatus) ipLookupStatus->setText(uiText("reputation.store.invalid"));
            return;
        }
        const QJsonArray records=doc.object().value("records").toArray();
        for(const QJsonValue &entry:records) {
            if(!entry.isObject() || reputationPeerData.size()>=4096) continue;
            const QJsonObject record=entry.toObject();
            const QString ip=record.value("ip").toString();
            if(!reputationPublicIp(ip) || reputationPeerData.contains(ip)) continue;
            const QJsonArray columns=record.value("columns").toArray();
            if(columns.size()!=6) continue;
            QStringList values;
            for(const QJsonValue &column:columns) values<<column.toString();
            if(values.first()!=ip) continue;
            // Stored table values may have been written in the other UI language.
            // Normalize known status labels so the current catalog is always used.
            const auto normalizeStoredStatus=[](QString &value,const QString &key) {
                const QString spanish=key=="reputation.peer.pending"?"Pendiente":
                    key=="reputation.peer.querying"?"Consultando…":
                    key=="reputation.peer.not_queried"?"No consultado":"Sin evaluar";
                const QString english=key=="reputation.peer.pending"?"Pending":
                    key=="reputation.peer.querying"?"Querying…":
                    key=="reputation.peer.not_queried"?"Not queried":"Not evaluated";
                if(value==spanish || value==english) value=uiText(key);
            };
            if(values.size()==6) {
                normalizeStoredStatus(values[1],"reputation.peer.pending");
                normalizeStoredStatus(values[2],"reputation.peer.pending");
                normalizeStoredStatus(values[3],"reputation.peer.not_queried");
                normalizeStoredStatus(values[4],"reputation.peer.pending");
                normalizeStoredStatus(values[5],"reputation.peer.not_evaluated");
            }
            reputationPeerData.insert(ip,values);
            const QDateTime first=QDateTime::fromString(record.value("first_seen").toString(),Qt::ISODate);
            const QDateTime last=QDateTime::fromString(record.value("last_seen").toString(),Qt::ISODate);
            reputationPeerFirstSeen.insert(ip,first.isValid()?first.toUTC():QDateTime::currentDateTimeUtc());
            reputationPeerLastSeen.insert(ip,last.isValid()?last.toUTC():reputationPeerFirstSeen.value(ip));
        }
        rebuildReputationPeerTable();
    }

    void pollMultiSourceSummary(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupMultiSource) return;
        if(attempt>=25) {
            ipLookupMultiSource->setText(uiText("reputation.multisource.timeout"));
            return;
        }
        requestIpc(QByteArray("IP_REPUTATION_SUMMARY ")+ip.toUtf8(),
            [this,ip,generation,attempt](const QByteArray &line) {
                if(generation!=ipLookupGeneration || !ipLookupMultiSource) return;
                if(!line.startsWith("OK provider=multisource ")) {
                    ipLookupMultiSource->setText(uiText("reputation.multisource.unavailable_prefix")+
                        QString::fromUtf8(line).left(120));
                    return;
                }
                const auto fields=ipcFields(line);
                const unsigned listed=fields.value("listed").toUInt();
                const unsigned evaluated=fields.value("evaluated").toUInt();
                const unsigned scope=fields.value("scope_listed").toUInt();
                const unsigned errors=fields.value("errors").toUInt();
                const unsigned stale=fields.value("stale").toUInt();
                const unsigned unsupported=fields.value("unsupported").toUInt();
                ipLookupMultiSource->setText(QString(
                    uiText("reputation.multisource.summary"))
                    .arg(listed).arg(evaluated).arg(errors).arg(stale).arg(unsupported).arg(scope));
                if(attempt+1<25) {
                    QTimer::singleShot(1000,this,[this,ip,generation,attempt] {
                        pollMultiSourceSummary(ip,generation,attempt+1);
                    });
                }
            });
    }

    void pollAbuseIpdb(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupAbuseIpdb) return;
        if(attempt>=25) {
            ipLookupAbuseIpdb->setText(uiText("reputation.status.timeout"));
            return;
        }
        requestIpc(QByteArray("IP_REPUTATION_STATUS ")+ip.toUtf8(),[this,ip,generation,attempt](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupAbuseIpdb) return;
            if(!line.startsWith("OK provider=abuseipdb ")) {
                ipLookupAbuseIpdb->setText(uiText("reputation.provider.unavailable_prefix")+QString("AbuseIPDB: ")+QString::fromUtf8(line).left(100)+")");
                return;
            }
            const auto fields=ipcFields(line);
            const QString state=fields.value("state");
            if(state=="PENDING") {
                ipLookupAbuseIpdb->setText(uiText("reputation.status.querying"));
                QTimer::singleShot(1000,this,[this,ip,generation,attempt] {
                    pollAbuseIpdb(ip,generation,attempt+1);
                });
                return;
            }
            if(state=="NO_CREDENTIALS") {
                ipLookupAbuseIpdb->setText(uiText("reputation.abuse.no_credentials"));
                return;
            }
            if(state!="COMPLETE") {
                const QString http=fields.value("http_status");
                ipLookupAbuseIpdb->setText(QString(uiText("reputation.abuse.failed")).arg(state,http.isEmpty()?QString():QString(" · HTTP %1").arg(http)));
                return;
            }
            const QByteArray body=QByteArray::fromBase64(fields.value("body_b64").toLatin1());
            QJsonParseError parseError;
            const QJsonDocument document=QJsonDocument::fromJson(body,&parseError);
            if(parseError.error!=QJsonParseError::NoError || !document.isObject()) {
                ipLookupAbuseIpdb->setText(uiText("reputation.abuse.invalid_json"));
                return;
            }
            const QJsonObject data=document.object().value("data").toObject();
            if(data.isEmpty()) {
                ipLookupAbuseIpdb->setText(uiText("reputation.abuse.no_data"));
                return;
            }
            const int score=data.value("abuseConfidenceScore").toInt(-1);
            const int reports=data.value("totalReports").toInt(-1);
            const QString country=data.value("countryCode").toString();
            const QString usage=data.value("usageType").toString();
            const QString isp=data.value("isp").toString();
            const QString last=data.value("lastReportedAt").toString();
            QStringList summary;
            if(score>=0) summary<<QString(uiText("reputation.abuse.score")).arg(score);
            if(reports>=0) summary<<QString(uiText("reputation.abuse.reports")).arg(reports);
            if(!country.isEmpty()) summary<<country;
            if(!usage.isEmpty()) summary<<usage;
            if(!isp.isEmpty()) summary<<isp;
            if(!last.isEmpty()) summary<<QString(uiText("reputation.abuse.last_report")).arg(last);
            ipLookupAbuseIpdb->setText(QString(uiText("reputation.abuse.result_prefix"))+(summary.isEmpty()?QString(uiText("reputation.status.data_received")):summary.join(" · ")));
            if(score>=0 && reports>=0)
                updateReputationPeerField(ip,5,
                    QString(uiText("reputation.abuse.peer_summary")).arg(score).arg(reports));
        });
    }

    void startAbuseIpdbLookup(const QString &ip,quint64 generation) {
        if(!ipLookupAbuseIpdb) return;
        ipLookupAbuseIpdb->setText(uiText("reputation.abuse.sending"));
        requestIpc(QByteArray("IP_REPUTATION_CHECK ")+ip.toUtf8(),[this,ip,generation](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupAbuseIpdb) return;
            if(!line.startsWith("OK provider=abuseipdb")) {
                ipLookupAbuseIpdb->setText(uiText("reputation.abuse.start_error_prefix")+
                    QString::fromUtf8(line).left(100)+").");
                return;
            }
            pollAbuseIpdb(ip,generation,0);
        });
    }

    void pollSpamcop(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupSpamcop) return;
        if(attempt>=25) {
            ipLookupSpamcop->setText(uiText("reputation.status.timeout"));
            return;
        }
        requestIpc(QByteArray("SPAMCOP_STATUS ")+ip.toUtf8(),[this,ip,generation,attempt](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupSpamcop) return;
            if(!line.startsWith("OK provider=spamcop_scbl ")) {
                ipLookupSpamcop->setText(uiText("reputation.provider.unavailable_prefix")+QString("SpamCop SCBL: ")+QString::fromUtf8(line).left(100)+")");
                spamcopPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            const auto fields=ipcFields(line);
            const QString state=fields.value("state");
            if(state=="PENDING" || state=="NOT_FOUND") {
                ipLookupSpamcop->setText(uiText("reputation.status.querying"));
                QTimer::singleShot(1000,this,[this,ip,generation,attempt] {
                    pollSpamcop(ip,generation,attempt+1);
                });
                return;
            }
            if(state=="LISTED") {
                const QString code=fields.value("code");
                const QString detail=code.isEmpty() || code=="-" ? "listada" : "listada ("+code+")";
                ipLookupSpamcop->setText(QString(uiText("reputation.spamcop.listed")).arg(detail));
                spamcopPeerSummary[ip]=uiText("reputation.state.listed");
            } else if(state=="NOT_LISTED") {
                ipLookupSpamcop->setText(uiText("reputation.status.not_listed_spamcop"));
                spamcopPeerSummary[ip]=uiText("reputation.state.not_listed");
            } else if(state=="UNSUPPORTED_IP") {
                ipLookupSpamcop->setText(uiText("reputation.spamcop.ipv6"));
                spamcopPeerSummary[ip]=uiText("reputation.state.unsupported");
            } else {
                ipLookupSpamcop->setText(QString(uiText("reputation.spamcop.inconclusive")).arg(state));
                spamcopPeerSummary[ip]=uiText("reputation.state.inconclusive_detail").arg(state);
            }
            updateDnsblPeerSummary(ip);
        });
    }

    void startSpamcopLookup(const QString &ip,quint64 generation) {
        if(!ipLookupSpamcop) return;
        ipLookupSpamcop->setText(uiText("reputation.spamcop.sending"));
        requestIpc(QByteArray("SPAMCOP_CHECK ")+ip.toUtf8(),[this,ip,generation](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupSpamcop) return;
            if(!line.startsWith("OK provider=spamcop_scbl")) {
                ipLookupSpamcop->setText(QString(uiText("reputation.spamcop.start_error")).arg(QString::fromUtf8(line).left(100)));
                spamcopPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            pollSpamcop(ip,generation,0);
        });
    }

    void pollDronebl(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupDronebl) return;
        if(attempt>=25) {
            ipLookupDronebl->setText(uiText("reputation.status.timeout"));
            return;
        }
        requestIpc(QByteArray("DRONEBL_STATUS ")+ip.toUtf8(),[this,ip,generation,attempt](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupDronebl) return;
            if(!line.startsWith("OK provider=dronebl ")) {
                ipLookupDronebl->setText(uiText("reputation.provider.unavailable_prefix")+QString("DroneBL: ")+QString::fromUtf8(line).left(100)+")");
                droneblPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            const auto fields=ipcFields(line);
            const QString state=fields.value("state");
            if(state=="PENDING" || state=="NOT_FOUND") {
                ipLookupDronebl->setText(uiText("reputation.status.querying"));
                QTimer::singleShot(1000,this,[this,ip,generation,attempt] {
                    pollDronebl(ip,generation,attempt+1);
                });
                return;
            }
            if(state=="LISTED") {
                const QString code=fields.value("code");
                ipLookupDronebl->setText(QString(uiText("reputation.dronebl.listed")).arg(code.isEmpty()?uiText("common.unknown"):code));
                droneblPeerSummary[ip]=uiText("reputation.state.listed");
            } else if(state=="NOT_LISTED") {
                ipLookupDronebl->setText(uiText("reputation.status.not_listed_dronebl"));
                droneblPeerSummary[ip]=uiText("reputation.state.not_listed");
            } else if(state=="UNSUPPORTED_IP") {
                ipLookupDronebl->setText(uiText("reputation.status.ipv6_unsupported"));
                droneblPeerSummary[ip]=uiText("reputation.state.unsupported");
            } else {
                ipLookupDronebl->setText(QString(uiText("reputation.dronebl.inconclusive")).arg(state));
                droneblPeerSummary[ip]=uiText("reputation.state.inconclusive_detail").arg(state);
            }
            updateDnsblPeerSummary(ip);
        });
    }

    void startDroneblLookup(const QString &ip,quint64 generation) {
        if(!ipLookupDronebl) return;
        ipLookupDronebl->setText(uiText("reputation.dronebl.sending"));
        requestIpc(QByteArray("DRONEBL_CHECK ")+ip.toUtf8(),[this,ip,generation](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupDronebl) return;
            if(!line.startsWith("OK provider=dronebl")) {
                ipLookupDronebl->setText(QString(uiText("reputation.dronebl.start_error")).arg(QString::fromUtf8(line).left(100)));
                droneblPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            pollDronebl(ip,generation,0);
        });
    }

    void pollPsbl(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupPsbl) return;
        if(attempt>=25) {
            ipLookupPsbl->setText(uiText("reputation.status.timeout"));
            return;
        }
        requestIpc(QByteArray("PSBL_STATUS ")+ip.toUtf8(),[this,ip,generation,attempt](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupPsbl) return;
            if(!line.startsWith("OK provider=psbl ")) {
                ipLookupPsbl->setText(uiText("reputation.provider.unavailable_prefix")+QString("PSBL: ")+QString::fromUtf8(line).left(100)+")");
                psblPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            const auto fields=ipcFields(line);
            const QString state=fields.value("state");
            if(state=="PENDING" || state=="NOT_FOUND") {
                ipLookupPsbl->setText(uiText("reputation.status.querying"));
                QTimer::singleShot(1000,this,[this,ip,generation,attempt] { pollPsbl(ip,generation,attempt+1); });
                return;
            }
            if(state=="LISTED") {
                ipLookupPsbl->setText(uiText("reputation.psbl.listed"));
                psblPeerSummary[ip]=uiText("reputation.state.listed");
            } else if(state=="NOT_LISTED") {
                ipLookupPsbl->setText(uiText("reputation.status.not_listed_psbl"));
                psblPeerSummary[ip]=uiText("reputation.state.not_listed");
            } else if(state=="UNSUPPORTED_IP") {
                ipLookupPsbl->setText(uiText("reputation.status.ipv6_unsupported"));
                psblPeerSummary[ip]=uiText("reputation.state.unsupported");
            } else {
                ipLookupPsbl->setText(QString(uiText("reputation.psbl.inconclusive")).arg(state));
                psblPeerSummary[ip]=uiText("reputation.state.inconclusive_detail").arg(state);
            }
            updateDnsblPeerSummary(ip);
        });
    }

    void startPsblLookup(const QString &ip,quint64 generation) {
        if(!ipLookupPsbl) return;
        ipLookupPsbl->setText(uiText("reputation.psbl.sending"));
        requestIpc(QByteArray("PSBL_CHECK ")+ip.toUtf8(),[this,ip,generation](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupPsbl) return;
            if(!line.startsWith("OK provider=psbl")) {
                ipLookupPsbl->setText(QString(uiText("reputation.psbl.start_error")).arg(QString::fromUtf8(line).left(100)));
                psblPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            pollPsbl(ip,generation,0);
        });
    }

    void pollUceprotect(const QString &ip,quint64 generation,int attempt) {
        if(generation!=ipLookupGeneration || !ipLookupUceprotect) return;
        if(attempt>=25) {
            ipLookupUceprotect->setText(uiText("reputation.status.timeout"));
            return;
        }
        requestIpc(QByteArray("UCEPROTECT_STATUS ")+ip.toUtf8(),[this,ip,generation,attempt](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupUceprotect) return;
            if(!line.startsWith("OK provider=uceprotect ")) {
                ipLookupUceprotect->setText(uiText("reputation.provider.unavailable_prefix")+QString("UCEPROTECT: ")+QString::fromUtf8(line).left(100)+")");
                uceprotectPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            const auto fields=ipcFields(line);
            const QString l1=fields.value("l1"), l2=fields.value("l2"), l3=fields.value("l3");
            if(l1=="PENDING" || l1=="NOT_FOUND" || l2=="PENDING" || l2=="NOT_FOUND" ||
               l3=="PENDING" || l3=="NOT_FOUND") {
                ipLookupUceprotect->setText(uiText("reputation.uce.querying_levels"));
                QTimer::singleShot(1000,this,[this,ip,generation,attempt] {
                    pollUceprotect(ip,generation,attempt+1);
                });
                return;
            }
            auto describe=[](const QString &state) {
                if(state=="LISTED") return QString(uiText("reputation.state.listed"));
                if(state=="NOT_LISTED") return QString(uiText("reputation.state.not_listed"));
                if(state=="UNSUPPORTED_IP") return QString(uiText("reputation.state.unsupported"));
                return QString(uiText("reputation.state.inconclusive"));
            };
            const QString summary=QString(uiText("reputation.uce.level_summary"))
                .arg(describe(l1),describe(l2),describe(l3));
            ipLookupUceprotect->setText(uiText("reputation.uce.prefix")+summary+
                uiText("reputation.uce.scope_note"));
            if(l1=="LISTED") uceprotectPeerSummary[ip]=uiText("reputation.uce.peer.l1_listed");
            else if(l1=="NOT_LISTED" && l2=="NOT_LISTED" && l3=="NOT_LISTED")
                uceprotectPeerSummary[ip]=uiText("reputation.uce.peer.all_not_listed");
            else if(l1=="NOT_LISTED" && (l2=="LISTED" || l3=="LISTED"))
                uceprotectPeerSummary[ip]=uiText("reputation.uce.peer.aggregate_listed");
            else uceprotectPeerSummary[ip]=uiText("reputation.state.inconclusive");
            updateDnsblPeerSummary(ip);
        });
    }

    void startUceprotectLookup(const QString &ip,quint64 generation) {
        if(!ipLookupUceprotect) return;
        ipLookupUceprotect->setText(uiText("reputation.uce.sending"));
        requestIpc(QByteArray("UCEPROTECT_CHECK ")+ip.toUtf8(),[this,ip,generation](const QByteArray &line) {
            if(generation!=ipLookupGeneration || !ipLookupUceprotect) return;
            if(!line.startsWith("OK provider=uceprotect")) {
                ipLookupUceprotect->setText(QString(uiText("reputation.uce.start_error")).arg(QString::fromUtf8(line).left(100)));
                uceprotectPeerSummary[ip]=uiText("reputation.state.inconclusive");
                updateDnsblPeerSummary(ip);
                return;
            }
            pollUceprotect(ip,generation,0);
        });
    }

    void startTorDirectoryLookup(const QString &ip,quint64 generation) {
        if(!ipLookupTor) return;
        requestIpc(QByteArray("TOR_DIRECTORY_STATUS ")+ip.toUtf8(),
            [this,ip,generation](const QByteArray &line) {
                if(generation!=ipLookupGeneration || !ipLookupTor) return;
                if(!line.startsWith("OK provider=tor_directory ")) {
                    ipLookupTor->setText(uiText("reputation.tor.unavailable_prefix")+
                        QString::fromUtf8(line).left(100)+").");
                    return;
                }
                const auto fields=ipcFields(line);
                const QString state=fields.value("state");
                const QString count=fields.value("addresses");
                if(state=="TOR_RELAY") {
                    const bool exit=fields.value("is_exit")=="1";
                    ipLookupTor->setText(exit
                        ? uiText("reputation.tor.exit_relay")+
                            count+uiText("reputation.tor.directory_addresses")
                        : uiText("reputation.tor.non_exit_relay")+
                            count+uiText("reputation.tor.directory_addresses"));
                } else if(state=="NOT_TOR_RELAY") {
                    ipLookupTor->setText(uiText("reputation.tor.not_relay")+
                        count+uiText("reputation.tor.private_bridges_note"));
                } else {
                    ipLookupTor->setText(uiText("reputation.tor.unavailable"));
                }
            });
    }

    void updateDnsblPeerSummary(const QString &ip) {
        QStringList parts;
        const QString spamcop=spamcopPeerSummary.value(ip);
        const QString dronebl=droneblPeerSummary.value(ip);
        const QString psbl=psblPeerSummary.value(ip);
        const QString uceprotect=uceprotectPeerSummary.value(ip);
        if(!spamcop.isEmpty()) parts<<"SpamCop: "+spamcop;
        if(!dronebl.isEmpty()) parts<<"DroneBL: "+dronebl;
        if(!psbl.isEmpty()) parts<<"PSBL: "+psbl;
        if(!uceprotect.isEmpty()) parts<<"UCEPROTECT: "+uceprotect;
        if(!parts.isEmpty()) updateReputationPeerField(ip,3,parts.join(" · "));
    }

    void updateReputationPeerField(const QString &ip,int column,const QString &value) {
        if(!reputationPeerData.contains(ip) || column<0 || column>=6) return;
        reputationPeerData[ip][column]=value;
        saveReputationStore();
        rebuildReputationPeerTable();
    }

    void rebuildReputationPeerTable() {
        if(!ipLookupResultsTable) return;
        ipLookupResultsTable->setUpdatesEnabled(false);
        ipLookupResultsTable->clearContents();
        ipLookupResultsTable->setRowCount(reputationPeerData.size());
        int row=0;
        for(auto it=reputationPeerData.cbegin();it!=reputationPeerData.cend();++it,++row) {
            for(int col=0;col<6;++col) {
                auto *item=new QTableWidgetItem(it.value().value(col));
                if(col==0) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if(col==5 && it.value().value(col)==uiText("reputation.peer.not_evaluated"))
                    item->setForeground(QColor("#64748b"));
                ipLookupResultsTable->setItem(row,col,item);
            }
        }
        ipLookupResultsTable->setUpdatesEnabled(true);
    }

    void refreshNetworkConnections() {
        if(networkConnectionsQueryActive || !networkConnectionsTable) return;
        networkConnectionsQueryActive=true;
        requestIpc("CONNECTIONS_PAGE",[this](const QByteArray &line) {
            networkConnectionsQueryActive=false;
            networkConnectionsTable->clearContents();
            networkConnectionsTable->setRowCount(25);
            if(!line.startsWith("OK schema=1")) {
                networkConnectionsStatus->setText(
                    uiText("network.connections.daemon_error")+QString::fromUtf8(line));
                return;
            }
            const auto fields=ipcFields(line);
            bool totalOk=false;
            const qulonglong total=fields.value("connections_total").toULongLong(&totalOk);
            const QByteArray decoded=QByteArray::fromBase64(
                fields.value("connections_b64").toLatin1());
            if(!totalOk || total>65536 || decoded.size()>49152) {
                networkConnectionsStatus->setText(uiText("network.connections.invalid_response"));
                return;
            }
            const QList<QByteArray> records=decoded.split('\n');
            QSet<QString> currentRemoteIps;
            int row=0;
            for(const QByteArray &record:records) {
                if(record.isEmpty()) continue;
                const QList<QByteArray> cells=record.split('@');
                if(cells.size()!=6) continue;
                const QString protocol=QString::fromLocal8Bit(cells.at(3));
                const QString remote=QString::fromLocal8Bit(cells.at(5));
                const QString remoteIp=reputationRemoteIp(remote);
                if(!remoteIp.isEmpty() && reputationPublicIp(remoteIp))
                    currentRemoteIps.insert(remoteIp);
                if(row>=25) continue;
                QString state=QStringLiteral("—");
                if(protocol.startsWith("tcp",Qt::CaseInsensitive))
                    state=remote=="*:*"?uiText("network.connections.state.listening"):
                        uiText("network.connections.state.connected");
                else if(protocol.startsWith("udp",Qt::CaseInsensitive))
                    state=remote=="*:*"?uiText("network.connections.state.no_remote"):
                        uiText("network.connections.state.associated");
                const QStringList values={
                    QString::fromLocal8Bit(cells.at(0)),
                    QString::fromLocal8Bit(cells.at(1)),
                    QString::fromLocal8Bit(cells.at(2)),
                    protocol,
                    QString::fromLocal8Bit(cells.at(4)),
                    remote,state
                };
                for(int col=0;col<values.size();++col) {
                    auto *item=new QTableWidgetItem(values.at(col));
                    if(col>=2 && col<=5)
                        item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    networkConnectionsTable->setItem(row,col,item);
                }
                ++row;
            }
            const QDateTime observedAt=QDateTime::currentDateTimeUtc();
            for(const QString &ip:currentRemoteIps) {
                if(!reputationPeerData.contains(ip)) {
                    reputationPeerData.insert(ip,
                        QStringList{ip,uiText("reputation.peer.pending"),uiText("reputation.peer.pending"),uiText("reputation.peer.not_queried"),uiText("reputation.peer.pending"),uiText("reputation.peer.not_evaluated")});
                    reputationPeerFirstSeen.insert(ip,observedAt);
                }
                reputationPeerLastSeen.insert(ip,observedAt);
            }
            if(reputationPeerData.size()>4096) {
                while(reputationPeerData.size()>4096) {
                    QString oldestIp;
                    QDateTime oldestTime;
                    for(auto it=reputationPeerLastSeen.cbegin();it!=reputationPeerLastSeen.cend();++it) {
                        if(oldestIp.isEmpty() || it.value()<oldestTime) {
                            oldestIp=it.key();
                            oldestTime=it.value();
                        }
                    }
                    if(oldestIp.isEmpty()) break;
                    reputationPeerData.remove(oldestIp);
                    reputationPeerFirstSeen.remove(oldestIp);
                    reputationPeerLastSeen.remove(oldestIp);
                }
            }
            saveReputationStore();
            rebuildReputationPeerTable();
            networkConnectionsStatus->setText(
                uiText("network.connections.summary")
                    .arg(total).arg(row));
            if(ipLookupStatus) {
                ipLookupStatus->setText(currentRemoteIps.isEmpty()
                    ?uiText("network.connections.no_public_ips")
                    :uiText("network.connections.public_ips").arg(currentRemoteIps.size()));
            }
        },131072);
    }

    void refreshNetworkData() {
        requestIpc("STATUS",[this](const QByteArray &line) {
            if(!line.startsWith("OK schema=1")) {
                
                daemonStateLabel->setText(uiText("network.daemon.unavailable"));
                networkContextValue->setText(uiText("reputation.common.no_data_es")); networkGatewayValue->setText(uiText("reputation.common.no_data_es"));
                networkPacketsValue->setText("—"); networkFindingsValue->setText("—");
                networkKernelValue->setText("—"); networkReadErrorsValue->setText("—");
                networkLanHint->setText(uiText("network.daemon.empty_state"));
                return;
            }
            const auto x=ipcFields(line);
            daemonStateLabel->setText(uiText("network.daemon.connected"));
            const QString ssid=QString::fromUtf8(QByteArray::fromHex(x.value("network_context_ssid_hex").toLatin1()));
            const QString bssid=x.value("network_context_bssid");
            networkContextValue->setText(ssid.isEmpty()?uiText("network.ssid.unavailable"):ssid);
            networkContextBody->setText(QStringLiteral("%1 · %2/%3 · BSSID %4")
                .arg(x.value("network_context_interface","—"),x.value("network_context_network","—"),
                     x.value("network_context_prefix","—"),bssid.isEmpty()?QStringLiteral("no disponible"):bssid));
            const QString gw=x.value("arp_gateway_ip");
            const QString gwState=x.value("arp_gateway_state");
            networkGatewayValue->setText(gw.isEmpty()?uiText("network.value.unavailable"):
                QStringLiteral("%1 · %2").arg(gw,gwState.isEmpty()?uiText("network.value.unknown_state"):gwState));
            networkPacketsValue->setText(x.value("network_packets","—"));
            networkFindingsValue->setText(x.value("network_scan_findings","—"));
            networkKernelValue->setText(x.value("network_kernel_dropped","—"));
            networkReadErrorsValue->setText(x.value("network_read_errors","—"));
        });
        refreshNetworkInterfaces();
        refreshNetworkLan();
        refreshNetworkConnections();
    }

    void refreshNetworkInterfaces() {
        if(!networkInterfacesTable) return;
        networkInterfacesTable->setUpdatesEnabled(false);
        networkInterfacesTable->clearContents();
        networkInterfacesTable->setRowCount(0);

        struct InterfaceRecord {
            QString type{uiText("network.interface.other")};
            QString state{uiText("network.interface.unknown")};
            QString mac{"-"};
            QString ipv4{"-"};
            QString ipv6{"-"};
            QString mtu{"-"};
        };
        QMap<QString,InterfaceRecord> inventory;
        struct ifaddrs *interfaces=nullptr;
        if(getifaddrs(&interfaces)!=0) {
            networkInterfacesStatus->setText(
                uiText("network.interfaces.native_error")
                    .arg(QString::fromLocal8Bit(strerror(errno))));
            networkInterfacesTable->setUpdatesEnabled(true);
            return;
        }

        const int control=socket(AF_INET,SOCK_DGRAM,0);
        for(struct ifaddrs *ifa=interfaces;ifa;ifa=ifa->ifa_next) {
            if(!ifa->ifa_name || !ifa->ifa_name[0]) continue;
            const QString name=QString::fromLocal8Bit(ifa->ifa_name);
            auto it=inventory.find(name);
            if(it==inventory.end()) {
                InterfaceRecord record;
                const unsigned int flags=ifa->ifa_flags;
                if(flags & IFF_UP)
                    record.state=(flags & IFF_RUNNING)?uiText("network.interface.running"):uiText("network.interface.no_link");
                else
                    record.state=uiText("network.interface.down");
                if(name=="lo0" || name.startsWith("lo"))
                    record.type=uiText("network.interface.loopback");
                else if(name.startsWith("bridge"))
                    record.type=uiText("network.interface.bridge");
                else if(name.startsWith("vlan"))
                    record.type=uiText("network.interface.vlan");
                else if(name.startsWith("wlan"))
                    record.type=uiText("network.interface.wifi");
                else if(name.startsWith("epair") || name.startsWith("vtnet") ||
                        name.startsWith("tap") || name.startsWith("tun"))
                    record.type=uiText("network.interface.virtual");
                else if(name.startsWith("pflog"))
                    record.type=uiText("network.interface.firewall_log");
                if(control>=0) {
                    struct ifreq request{};
                    const QByteArray nativeName=name.toLocal8Bit();
                    qstrncpy(request.ifr_name,nativeName.constData(),sizeof(request.ifr_name));
                    if(ioctl(control,SIOCGIFMTU,&request)==0)
                        record.mtu=QString::number(request.ifr_mtu);
                }
                it=inventory.insert(name,record);
            }
            if(!ifa->ifa_addr) continue;
            if(ifa->ifa_addr->sa_family==AF_LINK) {
                const auto *link=reinterpret_cast<const sockaddr_dl*>(ifa->ifa_addr);
                if(link->sdl_alen==6 && it->mac=="-") {
                    const auto *address=reinterpret_cast<const unsigned char*>(LLADDR(link));
                    it->mac=QString("%1:%2:%3:%4:%5:%6")
                        .arg(address[0],2,16,QChar('0')).arg(address[1],2,16,QChar('0'))
                        .arg(address[2],2,16,QChar('0')).arg(address[3],2,16,QChar('0'))
                        .arg(address[4],2,16,QChar('0')).arg(address[5],2,16,QChar('0')).toLower();
                }
                if(it->type=="Other" && link->sdl_type==IFT_ETHER)
                    it->type=uiText("network.interface.ethernet");
            } else if(ifa->ifa_addr->sa_family==AF_INET && it->ipv4=="-") {
                char address[INET_ADDRSTRLEN]{};
                const auto *sin=reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr);
                if(inet_ntop(AF_INET,&sin->sin_addr,address,sizeof(address)))
                    it->ipv4=QString::fromLatin1(address);
            } else if(ifa->ifa_addr->sa_family==AF_INET6 && it->ipv6=="-") {
                char address[INET6_ADDRSTRLEN]{};
                const auto *sin6=reinterpret_cast<const sockaddr_in6*>(ifa->ifa_addr);
                if(inet_ntop(AF_INET6,&sin6->sin6_addr,address,sizeof(address))) {
                    it->ipv6=QString::fromLatin1(address);
                    if(IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr))
                        it->ipv6+=QString("%")+name;
                }
            }
        }
        freeifaddrs(interfaces);
        if(control>=0) ::close(control);

        for(auto it=inventory.cbegin();it!=inventory.cend();++it) {
            const QStringList values={it.key(),it->type,it->state,it->mac,it->ipv4,it->ipv6,it->mtu};
            const int row=networkInterfacesTable->rowCount();
            networkInterfacesTable->insertRow(row);
            for(int col=0;col<values.size();++col) {
                auto *item=new QTableWidgetItem(values.at(col));
                if(col==0 || col==3 || col==4 || col==5)
                    item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if(col==2)
                    item->setForeground(it->state==uiText("network.interface.running")?
                        QColor("#15803d"):QColor("#64748b"));
                networkInterfacesTable->setItem(row,col,item);
            }
        }
        networkInterfacesTable->setUpdatesEnabled(true);
        networkInterfacesStatus->setText(
            uiText("network.interfaces.summary")
                .arg(inventory.size()));
    }

    void refreshNetworkLan() {
        const QByteArray search=networkLanSearch?networkLanSearch->text().trimmed().toUtf8().toHex():QByteArray();
        const QByteArray state=networkLanStateFilter?networkLanStateFilter->currentData().toString().toLatin1():QByteArray("ALL");
        const QByteArray classification=networkLanClassFilter?networkLanClassFilter->currentData().toString().toLatin1():QByteArray("ALL");
        requestIpc(QByteArray("LAN_PAGE ")+QByteArray::number(networkLanOffset)+QByteArray(" ")+state+QByteArray(" ")+classification+QByteArray(" ")+(search.isEmpty()?QByteArray("-"):search),
            [this](const QByteArray &line) { applyNetworkLanPage(line); });
    }

    void applyNetworkLanPage(const QByteArray &line) {
        if(!line.startsWith("OK schema=4")) {
            networkLanSummary->setText(uiText("network.lan.unavailable"));
            networkLanHint->setText(uiText("network.lan.daemon_error")+QString::fromUtf8(line));
            networkLanTable->clearContents(); networkLanTable->setRowCount(25);
            networkPageLabel->setText(uiText("common.page_unknown")); networkPrevious->setEnabled(false); networkNext->setEnabled(false);
            return;
        }
        const auto x=ipcFields(line);
        bool offsetOk=false,totalOk=false,allOk=false,ipsOk=false,onOk=false,offOk=false;
        const qulonglong offset=x.value("lan_offset").toULongLong(&offsetOk);
        const qulonglong total=x.value("lan_matched").toULongLong(&totalOk);
        const qulonglong allTotal=x.value("lan_total").toULongLong(&allOk);
        const qulonglong ips=x.value("lan_ip_records").toULongLong(&ipsOk);
        const qulonglong online=x.value("lan_online").toULongLong(&onOk);
        const qulonglong offline=x.value("lan_offline").toULongLong(&offOk);
        if(!offsetOk||!totalOk||!allOk||!ipsOk||!onOk||!offOk||offset>4096||total>4096||allTotal>4096||total>allTotal||ips>4096||
           online>allTotal||offline>allTotal||online+offline!=allTotal) {
            networkLanHint->setText(uiText("network.lan.invalid_metadata")); return;
        }
        networkLanOffset=static_cast<size_t>(offset); networkLanTotal=static_cast<size_t>(total);
        networkOnlineValue->setText(QString::number(online)); networkOfflineValue->setText(QString::number(offline));
        networkIpRecordsValue->setText(QString::number(ips));
        networkLanSummary->setText(uiText("network.lan.match_summary")
            .arg(QString::number(total),QString::number(allTotal),QString::number(ips)));
        networkLanHint->setText(uiText("network.lan.global_search_note"));
        networkLanTable->clearContents(); networkLanTable->setRowCount(25);
        const QStringList records=x.value("lan_records").split(QLatin1Char(';'),Qt::SkipEmptyParts);
        int row=0;
        for(const QString &record:records) {
            if(row>=25) break;
            const QStringList c=record.split(QLatin1Char('@'));
            if(c.size()!=11) continue;
            bool firstOk=false,lastOk=false,obsOk=false,ipCountOk=false,reappearOk=false;
            (void)c.at(2).toULongLong(&firstOk); const qulonglong last=c.at(3).toULongLong(&lastOk);
            (void)c.at(4).toULongLong(&obsOk); const qulonglong ipCount=c.at(7).toULongLong(&ipCountOk);
            const qulonglong reappear=c.at(9).toULongLong(&reappearOk);
            if(!firstOk||!lastOk||!obsOk||!ipCountOk||!reappearOk) continue;
            const QString seen=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(last)).toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QStringList cells={c.at(0),c.at(6),c.at(10),c.at(1),QString::number(ipCount),QString::number(reappear),seen};
            for(int col=0;col<cells.size();++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                if(col==1) item->setForeground(c.at(6)=="ONLINE"?QColor("#15803d"):QColor("#64748b"));
                if(col==0||col==3) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if(col==4||col==5) item->setTextAlignment(Qt::AlignRight|Qt::AlignVCenter);
                networkLanTable->setItem(row,col,item);
            }
            ++row;
        }
        networkPageLabel->setText(uiText("network.lan.page_summary")
            .arg(total==0?QStringLiteral("0"):QString::number(offset+1),
                 QString::number(offset+static_cast<qulonglong>(row)),QString::number(total)));
        networkPrevious->setEnabled(networkLanOffset>0);
        networkNext->setEnabled(networkLanOffset+25<networkLanTotal);
    }

    void openNetworkHistory() {
        const int row=networkLanTable?networkLanTable->currentRow():-1;
        if(row<0||!networkLanTable->item(row,0)||!networkHistoryDialog) return;
        const QString mac=networkLanTable->item(row,0)->text();
        static const QRegularExpression macPattern("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$");
        if(!macPattern.match(mac).hasMatch()) {
            networkHistoryStatus->setText(uiText("network.history.invalid_mac"));
            return;
        }
        selectedNetworkMac=mac;
        networkHistoryOffset=0;
        networkHistoryTotal=0;
        networkHistoryStatus->setText(uiText("network.history.querying_mac").arg(mac));
        networkHistoryTable->clearContents();
        networkHistoryTable->setRowCount(25);
        networkHistoryPageLabel->setText(uiText("network.history.loading"));
        historyPrevious->setEnabled(false);
        historyNext->setEnabled(false);
        networkHistoryDialog->show();
        networkHistoryDialog->raise();
        refreshNetworkHistory();
    }

    void refreshNetworkHistory() {
        if(selectedNetworkMac.isEmpty()) return;
        const QByteArray command=QByteArray("LAN_DEVICE ")+selectedNetworkMac.toLatin1()+
            QByteArray(" ")+QByteArray::number(networkHistoryOffset);
        requestIpc(command,[this](const QByteArray &line) { applyNetworkHistoryPage(line); },32768);
    }

    void applyNetworkHistoryPage(const QByteArray &line) {
        if(!line.startsWith("OK schema=1 device_mac=")) {
            networkHistoryStatus->setText(uiText("network.history.daemon_error")+QString::fromUtf8(line));
            networkHistoryTable->clearContents();
            historyPrevious->setEnabled(false);
            historyNext->setEnabled(false);
            return;
        }
        const auto x=ipcFields(line);
        bool offsetOk=false,totalOk=false;
        const qulonglong offset=x.value("device_offset").toULongLong(&offsetOk);
        const qulonglong total=x.value("device_records").toULongLong(&totalOk);
        if(!offsetOk||!totalOk||offset>4096||total>4096||
           x.value("device_mac")!=selectedNetworkMac) {
            networkHistoryStatus->setText(uiText("network.history.invalid_metadata"));
            return;
        }
        networkHistoryOffset=static_cast<size_t>(offset);
        networkHistoryTotal=static_cast<size_t>(total);
        networkHistoryStatus->setText(uiText("network.history.observed_summary")
            .arg(selectedNetworkMac,QString::number(total)));
        networkHistoryTable->clearContents();
        networkHistoryTable->setRowCount(25);
        const QStringList records=x.value("device_rows").split(QLatin1Char(';'),Qt::SkipEmptyParts);
        int row=0;
        for(const QString &record:records) {
            if(row>=25) break;
            const QStringList c=record.split(QLatin1Char('@'));
            if(c.size()!=10) continue;
            bool firstOk=false,lastOk=false,observationsOk=false,prefixOk=false,reappearOk=false;
            const qulonglong first=c.at(2).toULongLong(&firstOk);
            const qulonglong last=c.at(3).toULongLong(&lastOk);
            const qulonglong observations=c.at(4).toULongLong(&observationsOk);
            const uint prefix=c.at(7).toUInt(&prefixOk);
            const qulonglong reappear=c.at(9).toULongLong(&reappearOk);
            if(!firstOk||!lastOk||!observationsOk||!prefixOk||!reappearOk) continue;
            const QString firstText=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(first))
                .toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QString lastText=QDateTime::fromSecsSinceEpoch(static_cast<qint64>(last))
                .toLocalTime().toString("yyyy-MM-dd HH:mm:ss");
            const QString ssid=QString::fromUtf8(QByteArray::fromHex(c.at(5).toLatin1()));
            const QStringList cells={c.at(0),c.at(1),firstText,lastText,QString::number(observations),
                ssid.isEmpty()?QStringLiteral("—"):ssid,c.at(6),QString::number(prefix),c.at(8),
                QString::number(reappear)};
            for(int col=0;col<cells.size();++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                if(col==0||col==1) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                networkHistoryTable->setItem(row,col,item);
            }
            ++row;
        }
        networkHistoryPageLabel->setText(uiText("network.history.page_summary")
            .arg(total==0?QStringLiteral("0"):QString::number(offset+1),
                 QString::number(offset+static_cast<qulonglong>(row)),QString::number(total)));
        historyPrevious->setEnabled(networkHistoryOffset>0);
        historyNext->setEnabled(networkHistoryOffset+25<networkHistoryTotal);
    }

    QWidget *auditPage() {
        auto *page=new QWidget; auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,8,0,0); v->setSpacing(13);
        auto *stats=new QHBoxLayout; stats->setSpacing(12);
        auto addAuditStat=[&](const QString &title,QLabel **value,const QString &hint) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(15,12,15,12); box->setSpacing(6);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            *value=label("—","font-size:19px;font-weight:750;color:#172338;");
            box->addWidget(*value);
            box->addWidget(label(hint,"font-size:9px;color:#8491a5;"));
            p->setFixedHeight(84); stats->addWidget(p,1);
        };
        addAuditStat(uiText("security.audit.metric.total"),&auditTotalValue,uiText("security.audit.metric.total_hint"));
        addAuditStat(uiText("security.audit.metric.pass"),&auditPassValue,uiText("security.audit.metric.pass_hint"));
        addAuditStat(uiText("security.audit.metric.review"),&auditWarnValue,uiText("security.audit.metric.review_hint"));
        addAuditStat(uiText("security.audit.metric.errors"),&auditErrorValue,uiText("security.audit.metric.errors_hint"));
        addAuditStat(uiText("security.audit.metric.info"),&auditInfoValue,uiText("security.audit.metric.info_hint"));
        addAuditStat(uiText("security.audit.metric.skipped"),&auditSkipValue,uiText("security.audit.metric.skipped_hint"));
        v->addLayout(stats);
        auto *stateLine=new QHBoxLayout;
        auditStateLabel=label(uiText("security.audit.waiting"),"font-size:10px;font-weight:650;color:#64748b;");
        auditReload=new QPushButton(uiText("security.common.refresh"));
        stateLine->addWidget(auditStateLabel); stateLine->addStretch(); stateLine->addWidget(auditReload);
        v->addLayout(stateLine);
        auto *body=new QHBoxLayout; body->setSpacing(13);
        auto *list=panel(); auto *lv=new QVBoxLayout(list);
        lv->setContentsMargins(16,14,16,14); lv->setSpacing(11);
        auto *head=new QHBoxLayout;
        head->addWidget(label(uiText("security.audit.controls"),"font-size:14px;font-weight:750;color:#172338;"));
        head->addStretch();
        auditSearch=new QLineEdit; auditSearch->setPlaceholderText(uiText("security.audit.search")); auditSearch->setMaximumWidth(190);
        auditFilter=new QComboBox; auditFilter->addItem(uiText("security.filter.all"),"all"); auditFilter->addItem(uiText("security.filter.review"),"warn"); auditFilter->addItem(uiText("security.filter.pass"),"pass"); auditFilter->addItem(uiText("security.filter.errors"),"error"); auditFilter->addItem(uiText("security.filter.info"),"info"); auditFilter->addItem(uiText("security.filter.skipped"),"skip");
        head->addWidget(auditSearch); head->addWidget(auditFilter); lv->addLayout(head);
        auditTable=new QTableWidget(25,4);
        auditTable->setHorizontalHeaderLabels({uiText("security.audit.col.control"),uiText("security.audit.col.area"),uiText("security.audit.col.result"),uiText("security.audit.col.level")});
        auditTable->verticalHeader()->hide(); auditTable->setShowGrid(false);
        auditTable->setAlternatingRowColors(true);
        auditTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        auditTable->setSelectionMode(QAbstractItemView::SingleSelection);
        auditTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        auditTable->setSortingEnabled(false);
        auditTable->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        auditTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        auditTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        auditTable->verticalHeader()->setDefaultSectionSize(29);
        auditTable->setMinimumHeight(300); auditTable->setMaximumHeight(520);
        lv->addWidget(auditTable);
        auto *paging=new QHBoxLayout;
        auditPageLabel=label(uiText("common.page_unknown"),"font-size:10px;color:#536176;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:6px 9px;");
        auditPrevious=new QPushButton(uiText("common.previous")); auditNext=new QPushButton(uiText("common.next"));
        auditPrevious->setEnabled(false); auditNext->setEnabled(false);
        paging->addWidget(auditPageLabel); paging->addStretch(); paging->addWidget(auditPrevious); paging->addWidget(auditNext);
        lv->addLayout(paging);
        auto *detail=panel(); detail->setMinimumWidth(290);
        auto *detailOuter=new QVBoxLayout(detail);
        detailOuter->setContentsMargins(8,8,8,8);
        detailOuter->setSpacing(0);
        auto *detailScroll=new QScrollArea(detail);
        detailScroll->setObjectName("auditDetailScroll");
        detailScroll->setWidgetResizable(true);
        detailScroll->setFrameShape(QFrame::NoFrame);
        detailScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        auto *detailContent=new QWidget;
        auto *dv=new QVBoxLayout(detailContent);
        dv->setContentsMargins(9,8,9,12);
        dv->setSpacing(12);
        dv->addWidget(label(uiText("security.audit.detail"),"font-size:14px;font-weight:750;color:#172338;"));
        auditDetailTitle=label(uiText("security.audit.select"),"font-size:12px;font-weight:750;color:#334155;");
        auditDetailTitle->setWordWrap(true);
        auditDetailTitle->setMinimumWidth(0);
        auditDetailTitle->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
        dv->addWidget(auditDetailTitle);
        auditDetailStatus=label(uiText("security.common.no_selection"),"background:#f1f5f9;color:#64748b;border-radius:5px;padding:6px 9px;font-size:9px;font-weight:700;");
        dv->addWidget(auditDetailStatus,0,Qt::AlignLeft);
        auditDetailSummary=label(uiText("security.audit.summary_placeholder"),"font-size:11px;color:#64748b;");
        auditDetailSummary->setWordWrap(true);
        auditDetailSummary->setMinimumWidth(0);
        auditDetailSummary->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
        dv->addWidget(auditDetailSummary);

        auto addAuditDetailBlock=[&](const QString &heading,QLabel **target,int minimumHeight) {
            auto *card=new QFrame;
            const bool recommendation=target==&auditDetailRecommendation;
            card->setObjectName(recommendation?"auditRecommendationTile":"areaTile");
            auto *layout=new QVBoxLayout(card);
            layout->setContentsMargins(14,12,14,14);
            layout->setSpacing(10);
            auto *caption=label(heading,"font-size:10px;font-weight:800;color:#64748b;");
            caption->setMinimumWidth(0);
            caption->setWordWrap(true);
            layout->addWidget(caption);
            *target=label("—",recommendation
                ?"font-size:12px;font-weight:600;color:#334155;"
                :"font-size:12px;font-weight:500;color:#334155;");
            (*target)->setObjectName(recommendation?"auditRecommendationText":"auditEvidenceText");
            (*target)->setTextFormat(Qt::PlainText);
            (*target)->setWordWrap(true);
            (*target)->setMinimumWidth(0);
            (*target)->setMinimumHeight(minimumHeight);
            (*target)->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
            (*target)->setAlignment(Qt::AlignLeft|Qt::AlignTop);
            (*target)->setTextInteractionFlags(Qt::TextSelectableByMouse);
            layout->addWidget(*target);
            dv->addWidget(card);
        };
        addAuditDetailBlock(uiText("security.common.evidence"),&auditDetailEvidence,130);
        addAuditDetailBlock(uiText("security.common.recommendation"),&auditDetailRecommendation,120);
        auditDetailMeta=label("—","font-size:9px;color:#8491a5;");
        auditDetailMeta->setWordWrap(true);
        auditDetailMeta->setMinimumWidth(0);
        auditDetailMeta->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Preferred);
        dv->addWidget(auditDetailMeta);
        dv->addStretch(1);
        detailScroll->setWidget(detailContent);
        detailOuter->addWidget(detailScroll);
        body->addWidget(list,7); body->addWidget(detail,3); v->addLayout(body,1);
        QObject::connect(auditReload,&QPushButton::clicked,this,[this] { refreshAuditPage(); });
        QObject::connect(auditPrevious,&QPushButton::clicked,this,[this] {
            if(auditOffset>=25) { auditOffset-=25; renderAuditRows(); }
        });
        QObject::connect(auditNext,&QPushButton::clicked,this,[this] {
            if(auditOffset+25<static_cast<size_t>(auditFilteredRows.size())) { auditOffset+=25; renderAuditRows(); }
        });
        QObject::connect(auditSearch,&QLineEdit::textChanged,this,[this] { filterAuditRows(); });
        QObject::connect(auditFilter,&QComboBox::currentTextChanged,this,[this] { filterAuditRows(); });
        QObject::connect(auditTable,&QTableWidget::cellClicked,this,[this](int row,int) { showAuditDetail(row); });
        return page;
    }

    void refreshAuditPage() {
        const quint64 generation=++auditGeneration;
        auditStateLabel->setText(uiText("security.audit.loading"));
        auditReload->setEnabled(false);
        auditRows.clear();
        auditFilteredRows.clear();
        auditOffset=0;
        auditTable->clearContents();
        auditTable->setRowCount(25);
        auditDetailTitle->setText(uiText("security.audit.select"));
        auditDetailStatus->setText(uiText("security.common.loading"));
        auditDetailSummary->setText(uiText("security.audit.readonly_loading"));
        auditDetailEvidence->setText("—");
        auditDetailRecommendation->setText("—");
        fetchAuditChunk(generation,0,0);
    }

    void fetchAuditChunk(quint64 generation,size_t sourceOffset,size_t unreadable) {
        const QByteArray command=QByteArray("AUDIT_PAGE ")+QByteArray::number(sourceOffset)+QByteArray(" 25");
        requestIpcStream(command,[this,generation,sourceOffset,unreadable](const QByteArray &response) {
            if(generation!=auditGeneration) return;
            const QList<QByteArray> lines=response.split('\n');
            if(lines.isEmpty()||!lines.first().startsWith("OK schema=1")) {
                auditStateLabel->setText(QString::fromUtf8(response).trimmed());
                auditReload->setEnabled(true);
                if(!auditRows.isEmpty()) {
                    auditStateLabel->setText(uiText("security.audit.partial_summary")
                        .arg(auditTotal).arg(unreadable+(auditTotal-sourceOffset)));
                    filterAuditRows();
                }
                return;
            }
            const auto header=ipcFields(lines.first());
            const QString state=header.value("audit_state");
            bool totalOk=false,countOk=false;
            const qulonglong total=header.value("audit_total").toULongLong(&totalOk);
            const qulonglong count=header.value("audit_count","0").toULongLong(&countOk);
            if(!totalOk||!countOk||total>1024||count>25||count>total||
               sourceOffset>total||count>total-sourceOffset||
               (sourceOffset>0&&total!=auditTotal)) {
                auditStateLabel->setText(uiText("security.audit.invalid"));
                auditReload->setEnabled(true);
                return;
            }
            if(sourceOffset==0) {
                auditTotal=static_cast<size_t>(total);
                auditTotalValue->setText(QString::number(total));
                auditPassValue->setText(header.value("audit_pass","—"));
                auditWarnValue->setText(header.value("audit_warn","—"));
                auditInfoValue->setText(header.value("audit_info","0"));
                auditSkipValue->setText(header.value("audit_skip","0"));
                const qulonglong fail=header.value("audit_fail","0").toULongLong();
                const qulonglong error=header.value("audit_error","0").toULongLong();
                auditErrorValue->setText(QString::number(fail+error));
                if(state=="running") {
                    auditStateLabel->setText(uiText("security.audit.running"));
                    auditPageLabel->setText(uiText("security.common.running"));
                    auditReload->setEnabled(true);
                    return;
                }
                if(state=="none"||total==0) {
                    auditStateLabel->setText(uiText("security.audit.none"));
                    auditPageLabel->setText(uiText("security.common.no_results"));
                    auditReload->setEnabled(true);
                    return;
                }
            } else if(state!="complete") {
                auditStateLabel->setText(uiText("security.audit.invalid"));
                auditReload->setEnabled(true);
                return;
            }

            size_t pageUnreadable=0;
            size_t parsed=0;
            for(qsizetype i=1;i<lines.size();++i) {
                if(!lines.at(i).startsWith("OK schema=1")) continue;
                const auto x=ipcFields(lines.at(i));
                if(x.value("audit_state")!="complete"||x.value("audit_check").isEmpty()) {
                    ++pageUnreadable;
                    continue;
                }
                const auto decodeText=[&x](const QString &key,const QString &fallback) {
                    const QByteArray encoded=x.value(key).toLatin1();
                    if(encoded.isEmpty()) return fallback;
                    const QByteArray decoded=QByteArray::fromBase64(encoded);
                    if(decoded.isEmpty()&&!encoded.isEmpty()) return fallback;
                    return QString::fromUtf8(decoded);
                };
                auditRows.append({
                    x.value("audit_check"),x.value("audit_category","unknown"),
                    x.value("audit_status","unknown"),x.value("audit_severity","unknown"),
                    decodeText("audit_summary_b64",uiText("security.audit.value.no_summary")),
                    decodeText("audit_evidence_b64",uiText("security.audit.value.no_evidence")),
                    decodeText("audit_recommendation_b64",uiText("security.audit.value.no_recommendation")),
                    x.value("audit_source","unknown"),x.value("audit_privilege","unknown"),
                    x.value("audit_context","unknown"),x.value("audit_duration_ms","—"),
                    x.value("audit_timestamp","—")
                });
                ++parsed;
            }
            pageUnreadable+=static_cast<size_t>(count)-std::min(static_cast<size_t>(count),parsed);
            const size_t nextOffset=sourceOffset+static_cast<size_t>(count);
            const size_t totalUnreadable=unreadable+pageUnreadable;
            if(nextOffset<auditTotal) {
                if(count==0) {
                    auditStateLabel->setText(uiText("security.audit.partial_summary")
                        .arg(auditTotal).arg(totalUnreadable+(auditTotal-nextOffset)));
                    auditReload->setEnabled(true);
                    filterAuditRows();
                    return;
                }
                fetchAuditChunk(generation,nextOffset,totalUnreadable);
                return;
            }
            auditStateLabel->setText(totalUnreadable>0?
                uiText("security.audit.partial_summary")
                    .arg(auditTotal).arg(totalUnreadable):
                uiText("security.audit.summary")
                    .arg(auditTotal));
            auditReload->setEnabled(true);
            filterAuditRows();
        },262144);
    }

    void renderAuditRows() {
        auditTable->clearContents();
        auditTable->setRowCount(25);
        const size_t filteredTotal=static_cast<size_t>(auditFilteredRows.size());
        const size_t pageEnd=std::min(filteredTotal,auditOffset+25);
        int row=0;
        for(size_t position=auditOffset;position<pageEnd;++position) {
            const int sourceIndex=auditFilteredRows.at(static_cast<qsizetype>(position));
            if(sourceIndex<0||sourceIndex>=auditRows.size()) continue;
            const QStringList &data=auditRows.at(sourceIndex);
            if(data.size()<12) continue;
            const QString status=data.at(2).trimmed().toUpper();
            const QString statusKey=status=="PASS"||status=="OK"?"pass":
                status=="WARN"||status=="WARNING"?"warn":
                status=="FAIL"||status=="ERROR"?"error":
                status=="INFO"?"info":status=="SKIP"?"skip":"unknown";
            const QString statusLabel=uiText("security.audit.value."+statusKey);
            const QString area=uiText("security.audit.area."+data.at(1).toLower());
            const QStringList cells={data.at(0),area,statusLabel,data.at(3)};
            for(int col=0;col<4;++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                if(col==2) item->setData(Qt::UserRole,status);
                if(col==3) item->setText(data.at(3).trimmed().toUpper());
                item->setForeground(statusKey=="pass"?QColor("#15803d"):
                    statusKey=="error"?QColor("#dc2626"):
                    statusKey=="warn"?QColor("#c2410c"):QColor("#536176"));
                if(col==0) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                auditTable->setItem(row,col,item);
            }
            ++row;
        }
        auditPageLabel->setText(uiText("security.audit.page")
            .arg(filteredTotal==0?QStringLiteral("0"):QString::number(auditOffset+1),
                QString::number(pageEnd),QString::number(filteredTotal),QString::number(row)));
        auditPrevious->setEnabled(auditOffset>0);
        auditNext->setEnabled(auditOffset+25<filteredTotal);
        bool selected=false;
        for(int visibleRow=0;visibleRow<row;++visibleRow) {
            if(auditTable->item(visibleRow,0)) {
                auditTable->selectRow(visibleRow);
                showAuditDetail(visibleRow);
                selected=true;
                break;
            }
        }
        if(!selected) {
            auditDetailTitle->setText(uiText("security.audit.select"));
            auditDetailStatus->setText("—");
            auditDetailSummary->setText("—");
            auditDetailEvidence->setText("—");
            auditDetailRecommendation->setText("—");
            auditDetailMeta->setText("—");
        }
    }

    void filterAuditRows() {
        if(!auditTable||!auditSearch||!auditFilter) return;
        const QString query=auditSearch->text().trimmed();
        const QString filter=auditFilter->currentData().toString();
        auditFilteredRows.clear();
        for(qsizetype index=0;index<auditRows.size();++index) {
            const QStringList &data=auditRows.at(index);
            if(data.size()<12) continue;
            QString joined;
            for(const QString &field:data) joined+=field+" ";
            joined+=uiText("security.audit.area."+data.value(1).toLower());
            if(!query.isEmpty()&&!joined.contains(query,Qt::CaseInsensitive)) continue;
            const QString status=data.value(2).trimmed().toUpper();
            if(filter=="warn"&&status!="WARN"&&status!="WARNING") continue;
            if(filter=="pass"&&status!="PASS"&&status!="OK") continue;
            if(filter=="error"&&status!="FAIL"&&status!="ERROR") continue;
            if(filter=="info"&&status!="INFO") continue;
            if(filter=="skip"&&status!="SKIP") continue;
            auditFilteredRows.append(static_cast<int>(index));
        }
        auditOffset=0;
        renderAuditRows();
    }

    void showAuditDetail(int row) {
        if(row<0) return;
        const qsizetype filteredIndex=static_cast<qsizetype>(auditOffset)+row;
        if(filteredIndex>=auditFilteredRows.size()) return;
        const int sourceIndex=auditFilteredRows.at(filteredIndex);
        if(sourceIndex<0||sourceIndex>=auditRows.size()) return;
        const QStringList d=auditRows.at(sourceIndex);
        if(d.size()<12) return;
        const QString status=d.at(2).toUpper();
        auditDetailTitle->setText(d.at(0)+" · "+d.at(1));
        const QString statusKey=status=="PASS"||status=="OK"?"pass":
            status=="WARN"||status=="WARNING"?"warn":
            status=="FAIL"||status=="ERROR"?"error":
            status=="INFO"?"info":status=="SKIP"?"skip":"unknown";
        auditDetailStatus->setText(uiText("security.audit.value."+statusKey)+" · "+
            uiText("security.audit.severity."+d.at(3).toLower()));
        auditDetailStatus->setStyleSheet(status=="PASS"||status=="OK"?
            "background:#dcfce7;color:#15803d;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":
            status=="ERROR"||status=="FAIL"?
            "background:#fee2e2;color:#b91c1c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":
            "background:#fff7ed;color:#c2410c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");
        auditDetailSummary->setText(d.at(4));
        QStringList evidenceLines;
        const QStringList evidenceParts=d.at(5).split(';',Qt::SkipEmptyParts);
        for(QString part:evidenceParts) {
            part=part.trimmed();
            if(!part.isEmpty()) evidenceLines.append(part);
        }
        auditDetailEvidence->setText(evidenceLines.isEmpty()?d.at(5):evidenceLines.join('\n'));
        auditDetailRecommendation->setText(auditRecommendationText(d.at(6)));
        auditDetailMeta->setText(uiText("security.audit.meta")
            .arg(d.at(7),d.at(8),d.at(9),d.at(10),d.at(11)));
    }


    QWidget *vulnerabilityPage() {
        auto *page=new QWidget; auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,8,0,0); v->setSpacing(13);
        auto *stats=new QHBoxLayout; stats->setSpacing(12);
        auto addVulnStat=[&](const QString &title,QLabel **value,const QString &hint) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(15,12,15,12); box->setSpacing(6);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            *value=label("—","font-size:19px;font-weight:750;color:#172338;");
            box->addWidget(*value); box->addWidget(label(hint,"font-size:9px;color:#8491a5;"));
            p->setFixedHeight(84); stats->addWidget(p,1);
        };
        addVulnStat(uiText("security.vuln.metric.packages"),&vulnPackagesValue,uiText("security.vuln.metric.packages_hint"));
        addVulnStat(uiText("security.vuln.metric.cves"),&vulnCvesValue,uiText("security.vuln.metric.cves_hint"));
        addVulnStat(uiText("security.vuln.metric.kev"),&vulnKevValue,uiText("security.vuln.metric.kev_hint"));
        addVulnStat(uiText("security.vuln.metric.epss"),&vulnEpssValue,uiText("security.vuln.metric.epss_hint"));
        v->addLayout(stats);
        auto *stateLine=new QHBoxLayout;
        vulnStateLabel=label(uiText("security.vuln.waiting"),"font-size:10px;font-weight:650;color:#64748b;");
        vulnReload=new QPushButton(uiText("security.common.refresh"));
        stateLine->addWidget(vulnStateLabel); stateLine->addStretch(); stateLine->addWidget(vulnReload);
        v->addLayout(stateLine);
        auto *body=new QHBoxLayout; body->setSpacing(13);
        auto *left=panel(); auto *lv=new QVBoxLayout(left);
        lv->setContentsMargins(16,14,16,14); lv->setSpacing(11);
        auto *head=new QHBoxLayout;
        head->addWidget(label(uiText("security.vuln.title"),"font-size:14px;font-weight:750;color:#172338;"));
        head->addStretch();
        vulnSearch=new QLineEdit; vulnSearch->setPlaceholderText(uiText("security.vuln.search")); vulnSearch->setMaximumWidth(190);
        vulnFilter=new QComboBox; vulnFilter->addItems({uiText("security.vuln.filter.all"),uiText("security.vuln.filter.kev"),uiText("security.vuln.filter.epss"),uiText("security.vuln.filter.low")});
        head->addWidget(vulnSearch); head->addWidget(vulnFilter); lv->addLayout(head);
        vulnTable=new QTableWidget(25,5);
        vulnTable->setHorizontalHeaderLabels({uiText("security.vuln.col.cve"),uiText("security.vuln.col.package"),uiText("security.vuln.col.kev"),uiText("security.vuln.col.epss"),uiText("security.vuln.col.priority")});
        vulnTable->verticalHeader()->hide(); vulnTable->setShowGrid(false); vulnTable->setAlternatingRowColors(true);
        vulnTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        vulnTable->setSelectionMode(QAbstractItemView::SingleSelection);
        vulnTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        vulnTable->setSortingEnabled(false);
        vulnTable->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        vulnTable->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        vulnTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        vulnTable->verticalHeader()->setDefaultSectionSize(29);
        vulnTable->setMinimumHeight(300); vulnTable->setMaximumHeight(520);
        lv->addWidget(vulnTable);
        auto *paging=new QHBoxLayout;
        vulnPageLabel=label(uiText("common.page_unknown"),"font-size:10px;color:#536176;background:#f1f5f9;border:1px solid #e2e8f0;border-radius:6px;padding:6px 9px;");
        vulnPrevious=new QPushButton(uiText("common.previous")); vulnNext=new QPushButton(uiText("common.next"));
        vulnPrevious->setEnabled(false); vulnNext->setEnabled(false);
        paging->addWidget(vulnPageLabel); paging->addStretch(); paging->addWidget(vulnPrevious); paging->addWidget(vulnNext);
        lv->addLayout(paging);
        auto *detail=panel(); detail->setMinimumWidth(270);
        auto *dv=new QVBoxLayout(detail); dv->setContentsMargins(17,15,17,15); dv->setSpacing(11);
        dv->addWidget(label(uiText("security.vuln.detail"),"font-size:14px;font-weight:750;color:#172338;"));
        vulnDetailCve=label(uiText("security.vuln.select"),"font-size:12px;font-weight:750;color:#172338;");
        vulnDetailCve->setWordWrap(true); dv->addWidget(vulnDetailCve);
        vulnDetailPriority=label(uiText("security.common.no_selection"),"background:#f1f5f9;color:#64748b;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");
        dv->addWidget(vulnDetailPriority,0,Qt::AlignLeft);
        vulnDetailPackage=label(uiText("security.vuln.package_empty"),"font-size:10px;color:#536176;");
        vulnDetailPackage->setWordWrap(true); dv->addWidget(vulnDetailPackage);
        dv->addWidget(label(uiText("security.vuln.description"),"font-size:9px;font-weight:800;color:#8793a5;"));
        vulnDetailDescription=label(uiText("security.vuln.description_placeholder"));
        vulnDetailDescription->setWordWrap(true); vulnDetailDescription->setStyleSheet("font-size:10px;color:#64748b;");
        dv->addWidget(vulnDetailDescription);
        dv->addWidget(label(uiText("security.vuln.impact_sources"),"font-size:9px;font-weight:800;color:#8793a5;"));
        vulnDetailSource=label("—"); vulnDetailSource->setWordWrap(true);
        vulnDetailSource->setStyleSheet("background:#f8fafc;color:#536176;border:1px solid #edf1f5;border-radius:6px;padding:8px;font-size:10px;");
        dv->addWidget(vulnDetailSource);
        dv->addWidget(label(uiText("security.vuln.interpretation"),"font-size:9px;font-weight:800;color:#8793a5;"));
        vulnDetailInterpretation=label("—"); vulnDetailInterpretation->setWordWrap(true);
        vulnDetailInterpretation->setStyleSheet("font-size:10px;color:#536176;"); dv->addWidget(vulnDetailInterpretation);
        dv->addStretch();
        body->addWidget(left,7); body->addWidget(detail,3); v->addLayout(body,1);
        QObject::connect(vulnReload,&QPushButton::clicked,this,[this] { refreshVulnerabilityPage(); });
        QObject::connect(vulnPrevious,&QPushButton::clicked,this,[this] {
            if(vulnOffset>=25) { vulnOffset-=25; renderVulnerabilityRows(); }
        });
        QObject::connect(vulnNext,&QPushButton::clicked,this,[this] {
            if(vulnOffset+25<vulnTotal) { vulnOffset+=25; renderVulnerabilityRows(); }
        });
        QObject::connect(vulnSearch,&QLineEdit::textChanged,this,[this] {
            vulnOffset=0; filterVulnerabilityRows();
        });
        QObject::connect(vulnFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            vulnOffset=0; filterVulnerabilityRows();
        });
        QObject::connect(vulnTable,&QTableWidget::cellClicked,this,[this](int row,int) { showVulnerabilityDetail(row); });
        return page;
    }

    QWidget *integrityPage() {
        auto *page=new QWidget; auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,8,0,0); v->setSpacing(14);
        auto *stats=new QHBoxLayout; stats->setSpacing(12);
        auto addMetric=[&](const QString &title,QLabel **value,const QString &hint) {
            auto *p=panel(); auto *box=new QVBoxLayout(p);
            box->setContentsMargins(16,13,16,12); box->setSpacing(6);
            box->addWidget(label(title,"font-size:9px;font-weight:800;color:#68758a;"));
            *value=label("—","font-size:22px;font-weight:750;color:#172338;");
            box->addWidget(*value);
            box->addWidget(label(hint,"font-size:9px;color:#8491a5;"));
            p->setFixedHeight(90); stats->addWidget(p,1);
        };
        addMetric(uiText("security.integrity.metric.entries"),&integrityEntriesValue,uiText("security.integrity.metric.entries_hint"));
        addMetric(uiText("security.integrity.metric.files"),&integrityFilesValue,uiText("security.integrity.metric.files_hint"));
        addMetric(uiText("security.integrity.metric.directories"),&integrityDirectoriesValue,uiText("security.integrity.metric.directories_hint"));
        addMetric(uiText("security.integrity.metric.symlinks"),&integritySymlinksValue,uiText("security.integrity.metric.symlinks_hint"));
        v->addLayout(stats);
        auto *status=panel(); auto *sv=new QVBoxLayout(status);
        sv->setContentsMargins(18,16,18,16); sv->setSpacing(10);
        auto *head=new QHBoxLayout;
        head->addWidget(label(uiText("security.integrity.title"),"font-size:14px;font-weight:750;color:#172338;"));
        head->addStretch();
        auto *reload=new QPushButton(uiText("security.common.refresh"));
        head->addWidget(reload); sv->addLayout(head);
        integrityStateLabel=label(uiText("security.integrity.querying"),"font-size:11px;font-weight:650;color:#536176;");
        integrityStateLabel->setWordWrap(true); sv->addWidget(integrityStateLabel);
        auto *note=label(uiText("security.integrity.note"),
            "font-size:10px;color:#64748b;background:#f8fafc;border:1px solid #edf1f5;border-radius:6px;padding:9px;");
        note->setWordWrap(true); sv->addWidget(note);
        v->addWidget(status);
        auto *details=panel(); auto *dv=new QVBoxLayout(details);
        dv->setContentsMargins(15,12,15,12); dv->setSpacing(6);
        dv->addWidget(label(uiText("security.integrity.coverage"),"font-size:14px;font-weight:750;color:#172338;"));
        integrityOtherValue=label(uiText("security.integrity.other_empty"),"font-size:11px;color:#536176;");
        dv->addWidget(integrityOtherValue);
        dv->addWidget(label(uiText("security.integrity.coverage_note"),
            "font-size:10px;color:#8491a5;"));
        v->addWidget(details);
        auto *verify=panel(); auto *vv=new QVBoxLayout(verify);
        vv->setContentsMargins(15,12,15,12); vv->setSpacing(7);
        vv->addWidget(label(uiText("security.integrity.last_verify"),"font-size:14px;font-weight:750;color:#172338;"));
        integrityVerifySummary=label(uiText("security.integrity.no_verify"),
            "font-size:11px;color:#536176;");
        integrityVerifySummary->setWordWrap(true); vv->addWidget(integrityVerifySummary);
        integrityChangesTable=new QTableWidget(0,3);
        integrityChangesTable->setHorizontalHeaderLabels({uiText("security.integrity.col.type"),uiText("security.integrity.col.path"),uiText("security.integrity.col.result")});
        integrityChangesTable->verticalHeader()->hide();
        integrityChangesTable->setShowGrid(false);
        integrityChangesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        integrityChangesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        integrityChangesTable->horizontalHeader()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
        integrityChangesTable->horizontalHeader()->setSectionResizeMode(1,QHeaderView::Stretch);
        integrityChangesTable->horizontalHeader()->setSectionResizeMode(2,QHeaderView::ResizeToContents);
        integrityChangesTable->setMinimumHeight(130);
        vv->addWidget(integrityChangesTable,1);
        v->addWidget(verify,1);
        QObject::connect(reload,&QPushButton::clicked,this,[this] { refreshIntegrityPage(); });
        return page;
    }

    void refreshIntegrityPage() {
        const quint64 generation=++integrityGeneration;
        integrityStateLabel->setText(uiText("security.integrity.loading"));
        requestIpc("INTEGRITY_SUMMARY",[this,generation](const QByteArray &line) {
            if(generation!=integrityGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                integrityStateLabel->setText(QString::fromUtf8(line).trimmed());
                integrityEntriesValue->setText("—"); integrityFilesValue->setText("—");
                integrityDirectoriesValue->setText("—"); integritySymlinksValue->setText("—");
                integrityOtherValue->setText(uiText("security.integrity.other_empty"));
                return;
            }
            const auto x=ipcFields(line);
            if(x.value("integrity_state")!="available") {
                integrityStateLabel->setText(uiText("security.integrity.none"));
                integrityEntriesValue->setText("0"); integrityFilesValue->setText("0");
                integrityDirectoriesValue->setText("0"); integritySymlinksValue->setText("0");
                integrityOtherValue->setText(uiText("security.integrity.other_zero"));
                return;
            }
            bool entriesOk=false,filesOk=false,dirsOk=false,linksOk=false,otherOk=false;
            const qulonglong entries=x.value("integrity_entries").toULongLong(&entriesOk);
            const qulonglong files=x.value("integrity_files").toULongLong(&filesOk);
            const qulonglong dirs=x.value("integrity_directories").toULongLong(&dirsOk);
            const qulonglong links=x.value("integrity_symlinks").toULongLong(&linksOk);
            const qulonglong other=x.value("integrity_other").toULongLong(&otherOk);
            if(!entriesOk||!filesOk||!dirsOk||!linksOk||!otherOk||
               files+dirs+links+other!=entries) {
                integrityStateLabel->setText(uiText("security.integrity.invalid"));
                return;
            }
            integrityEntriesValue->setText(QString::number(entries));
            integrityFilesValue->setText(QString::number(files));
            integrityDirectoriesValue->setText(QString::number(dirs));
            integritySymlinksValue->setText(QString::number(links));
            integrityOtherValue->setText(uiText("security.integrity.other_summary")
                .arg(other).arg(x.value("integrity_policy","—"),x.value("integrity_roots","—")));
            integrityStateLabel->setText(uiText("security.integrity.available"));
            requestIpcStream("INTEGRITY_RESULT",[this,generation](const QByteArray &report) {
                if(generation!=integrityGeneration) return;
                integrityChangesTable->setRowCount(0);
                if(!report.startsWith("OK schema=1 integrity_report=1 ")) {
                    integrityVerifySummary->setText(uiText("security.integrity.no_verify"));
                    return;
                }
                const QList<QByteArray> lines=report.split('\n');
                const auto header=ipcFields(lines.value(0));
                bool countOk=false;
                const int count=header.value("integrity_count").toInt(&countOk);
                if(!countOk||count<0||count>100||lines.size()<count+1) {
                    integrityVerifySummary->setText(uiText("security.integrity.verify_invalid"));
                    return;
                }
                const auto number=[&header](const QString &key) {
                    return header.value(key,"0");
                };
                const QDateTime checked=QDateTime::fromSecsSinceEpoch(
                    header.value("timestamp").toLongLong(),QTimeZone::UTC);
                integrityVerifySummary->setText(uiText("security.integrity.verify_summary")
                    .arg(checked.isValid()?checked.toLocalTime().toString("yyyy-MM-dd HH:mm:ss"):uiText("security.common.date_unavailable"),
                         number("entries"),number("unchanged"),number("added"),
                         number("removed"),number("modified"),number("bytes_hashed")));
                for(int i=0;i<count;i++) {
                    const QByteArray record=lines.value(i+1);
                    const int sep=record.indexOf(" path_hex=");
                    if(!record.startsWith("change=")||sep<0) continue;
                    const QString kind=QString::fromLatin1(record.mid(7,sep-7));
                    const QString kindKey=kind=="added"?"added":kind=="removed"?"removed":
                        kind=="modified"?"modified":kind=="unchanged"?"unchanged":"unknown";
                    const QByteArray hex=record.mid(sep+10);
                    if(hex.size()%2!=0||hex.size()>512) continue;
                    const QByteArray path=QByteArray::fromHex(hex);
                    auto *itemType=new QTableWidgetItem(uiText("security.integrity.change."+kindKey));
                    auto *itemPath=new QTableWidgetItem(QString::fromUtf8(path));
                    auto *itemResult=new QTableWidgetItem(uiText("security.integrity.detected"));
                    integrityChangesTable->insertRow(integrityChangesTable->rowCount());
                    const int row=integrityChangesTable->rowCount()-1;
                    integrityChangesTable->setItem(row,0,itemType);
                    integrityChangesTable->setItem(row,1,itemPath);
                    integrityChangesTable->setItem(row,2,itemResult);
                }
            },65536);
        });
    }

    void requestIpcStream(const QByteArray &command,
        const std::function<void(const QByteArray &)> &done,qsizetype limit=131072) {
        auto *sock=new QLocalSocket(this);
        auto *timer=new QTimer(sock); timer->setSingleShot(true);
        auto data=std::make_shared<QByteArray>();
        auto completed=std::make_shared<bool>(false);
        const bool auditCommand=command.startsWith("AUDIT_PAGE ");
        const bool integrityCommand=command=="INTEGRITY_RESULT";
        const QString countKey=auditCommand?QStringLiteral("audit_count"):
            integrityCommand?QStringLiteral("integrity_count"):QStringLiteral("vuln_count");
        const int maxCount=auditCommand?25:(integrityCommand?100:50);
        auto finish=[sock,timer,completed,done](const QByteArray &response) {
            if(*completed) return;
            *completed=true;
            timer->stop();
            done(response);
            sock->deleteLater();
        };
        QObject::connect(sock,&QLocalSocket::connected,sock,[sock,command] {
            const QByteArray request=command+QByteArray("\n");
            if(sock->write(request)!=request.size()||!sock->flush())
                sock->abort();
        });
        QObject::connect(sock,&QLocalSocket::readyRead,sock,[sock,data,completed,finish,limit,countKey,maxCount] {
            if(!*completed&&sock->isOpen())
                data->append(sock->readAll());
            if(*completed) return;
            if(data->size()>limit) {
                finish("ERROR oversized IPC response");
                return;
            }
            const qsizetype headerEnd=data->indexOf('\n');
            if(headerEnd<0) return;
            const QByteArray header=data->left(headerEnd);
            if(!header.startsWith("OK schema=1")) {
                finish(header);
                return;
            }
            const QRegularExpression countRe(
                QStringLiteral("(?:^|\\s)%1=([0-9]+)(?:\\s|$)").arg(countKey));
            const auto match=countRe.match(QString::fromLatin1(header));
            if(!match.hasMatch()) {
                finish("ERROR malformed page header: missing record count");
                return;
            }
            bool countOk=false;
            const int expected=match.captured(1).toInt(&countOk);
            if(!countOk||expected<0||expected>maxCount) {
                finish("ERROR invalid page record count");
                return;
            }
            if(data->count('\n')>=expected+1)
                finish(*data);
        });
        QObject::connect(sock,&QLocalSocket::disconnected,sock,[sock,data,completed,finish] {
            // A complete page may already have been delivered from readyRead.
            // Do not read the socket again when the disconnect arrives afterward.
            if(!*completed && sock->isOpen() && sock->bytesAvailable()>0)
                data->append(sock->readAll());
            finish(*data);
        });
        QObject::connect(sock,&QLocalSocket::errorOccurred,sock,
            [data,finish](QLocalSocket::LocalSocketError) {
                if(!data->isEmpty()) finish(*data);
                else finish("ERROR daemon IPC unavailable");
            });
        QObject::connect(timer,&QTimer::timeout,sock,[sock,data,finish] {
            if(!data->isEmpty()) finish(*data);
            else finish("ERROR daemon IPC timeout");
            sock->abort();
        });
        timer->start(5000);
        const QString path=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
            .arg(static_cast<qulonglong>(getuid()));
        sock->connectToServer(path,QIODevice::ReadWrite);
    }

    void refreshVulnerabilityPage() {
        const quint64 generation=++vulnGeneration;
        vulnOffset=0; vulnTotal=0; vulnSourceTotal=0;
        vulnAllRows.clear(); vulnFilteredRows.clear(); vulnRows.clear();
        vulnPrevious->setEnabled(false); vulnNext->setEnabled(false);
        vulnTable->clearContents(); vulnTable->setRowCount(25);
        vulnPageLabel->setText(uiText("security.vuln.loading"));
        vulnReload->setEnabled(false);
        vulnStateLabel->setText(uiText("security.vuln.reading"));
        requestIpc("VULN_PAGE summary 0",[this,generation](const QByteArray &line) {
            if(generation!=vulnGeneration) return;
            if(!line.startsWith("OK schema=1")) {
                vulnStateLabel->setText(QString::fromUtf8(line)); vulnReload->setEnabled(true); return;
            }
            const auto x=ipcFields(line);
            if(x.value("vuln_state")!="available") {
                vulnStateLabel->setText(uiText("security.vuln.none"));
                vulnPackagesValue->setText("—"); vulnCvesValue->setText("—");
                vulnKevValue->setText("—"); vulnEpssValue->setText("—");
                vulnTotal=0; vulnSourceTotal=0; vulnAllRows.clear();
                filterVulnerabilityRows(); vulnReload->setEnabled(true); return;
            }
            bool packagesOk=false,cvesOk=false,kevOk=false,epssElevatedOk=false;
            bool epssModerateOk=false,totalOk=false;
            const qulonglong packages=x.value("unique_packages").toULongLong(&packagesOk);
            const qulonglong cves=x.value("unique_cves").toULongLong(&cvesOk);
            const qulonglong kev=x.value("priority_known_exploited").toULongLong(&kevOk);
            const qulonglong epssElevated=x.value("priority_elevated","0").toULongLong(&epssElevatedOk);
            const qulonglong epssModerate=x.value("priority_moderate","0").toULongLong(&epssModerateOk);
            const qulonglong epss=epssElevated+epssModerate;
            const qulonglong lower=x.value("priority_lower","0").toULongLong();
            const qulonglong affected=x.value("matches").toULongLong(&totalOk);
            if(!packagesOk||!cvesOk||!kevOk||!epssElevatedOk||!epssModerateOk||!totalOk) {
                vulnStateLabel->setText(uiText("security.vuln.invalid"));
                vulnReload->setEnabled(true); return;
            }
            vulnPackagesValue->setText(QString::number(packages));
            vulnCvesValue->setText(QString::number(cves));
            vulnKevValue->setText(QString::number(kev));
            vulnEpssValue->setText(QString::number(epss));
            const QString kevState=x.value("kev_catalog","unavailable");
            const QString epssState=x.value("epss_catalog","unavailable");
            vulnStateLabel->setText(uiText("security.vuln.summary")
                .arg(affected).arg(kevState,epssState).arg(lower));
            loadVulnerabilityBatch(generation,0);
        });
    }

    void loadVulnerabilityBatch(quint64 generation,size_t offset) {
        requestIpcStream(QByteArray("VULN_PAGE findings ")+QByteArray::number(offset)+QByteArray(" 50"),
            [this,generation,offset](const QByteArray &response) {
                if(generation!=vulnGeneration) return;
                const QList<QByteArray> lines=response.split('\n');
                if(lines.isEmpty()||!lines.first().startsWith("OK schema=1")) {
                    vulnStateLabel->setText(QString::fromUtf8(response).trimmed());
                    vulnReload->setEnabled(true); return;
                }
                const auto header=ipcFields(lines.first());
                bool totalOk=false;
                const qulonglong total=header.value("vuln_total").toULongLong(&totalOk);
                if(header.value("vuln_state")!="available"||!totalOk||total>32768||offset>total) {
                    vulnStateLabel->setText(uiText("security.vuln.list_unavailable"));
                    vulnReload->setEnabled(true); return;
                }
                if(offset==0) vulnSourceTotal=static_cast<size_t>(total);
                else if(vulnSourceTotal!=static_cast<size_t>(total)) {
                    vulnStateLabel->setText(uiText("security.vuln.changed"));
                    vulnReload->setEnabled(true); return;
                }
                for(qsizetype i=1;i<lines.size();++i) {
                    if(!lines.at(i).startsWith("AFFECTED ")) continue;
                    const auto r=ipcFields(QByteArray("RECORD ")+lines.at(i));
                    const QString cve=r.value("cve");
                    if(cve.isEmpty()) continue;
                    vulnAllRows.append({cve,r.value("package"),r.value("version"),r.value("vuxml"),
                        r.value("origin"),r.value("range"),r.value("kev"),r.value("epss"),
                        r.value("epss_percentile"),r.value("epss_date"),r.value("priority"),
                        r.value("topic"),r.value("description")});
                }
                const size_t received=static_cast<size_t>(vulnAllRows.size());
                vulnStateLabel->setText(uiText("security.vuln.progress")
                    .arg(received).arg(vulnSourceTotal)
                    .arg(vulnSourceTotal?static_cast<qulonglong>(received*100/vulnSourceTotal):100));
                const size_t next=offset+50;
                if(next<vulnSourceTotal) {
                    loadVulnerabilityBatch(generation,next);
                    return;
                }
                if(vulnAllRows.size()!=static_cast<qsizetype>(vulnSourceTotal)) {
                    vulnStateLabel->setText(uiText("security.vuln.incomplete")
                        .arg(vulnAllRows.size()).arg(vulnSourceTotal));
                    vulnReload->setEnabled(true); return;
                }
                vulnStateLabel->setText(vulnStateLabel->text()+uiText("security.vuln.loaded_suffix")
                    .arg(vulnAllRows.size()));
                filterVulnerabilityRows();
                vulnReload->setEnabled(true);
            },240000);
    }

    void filterVulnerabilityRows() {
        if(!vulnTable||!vulnSearch||!vulnFilter) return;
        const QString needle=vulnSearch->text().trimmed();
        const int mode=vulnFilter->currentIndex();
        vulnFilteredRows.clear();
        for(const QStringList &d:vulnAllRows) {
            if(d.size()<13) continue;
            const QString joined=d.join(" ");
            bool match=needle.isEmpty()||joined.contains(needle,Qt::CaseInsensitive);
            const QString priority=d.at(10);
            const QString kev=d.at(6);
            if(mode==1&&kev!="listed") match=false;
            else if(mode==2&&priority!="elevated"&&priority!="moderate"&&priority!="known_exploited") match=false;
            else if(mode==3&&priority!="lower") match=false;
            if(match) vulnFilteredRows.append(d);
        }
        vulnTotal=static_cast<size_t>(vulnFilteredRows.size());
        const size_t maxOffset=vulnTotal==0?0:((vulnTotal-1)/25)*25;
        if(vulnOffset>maxOffset) vulnOffset=maxOffset;
        renderVulnerabilityRows();
    }

    void renderVulnerabilityRows() {
        if(!vulnTable) return;
        vulnRows.clear();
        const size_t begin=std::min(vulnOffset,vulnTotal);
        const size_t end=std::min(begin+25,vulnTotal);
        for(size_t i=begin;i<end;++i) vulnRows.append(vulnFilteredRows.at(static_cast<qsizetype>(i)));
        vulnTable->clearContents(); vulnTable->setRowCount(25);
        int row=0;
        for(const QStringList &d:vulnRows) {
            const QString kev=d.at(6)=="listed"?uiText("security.vuln.value.listed"):d.at(6)=="not_listed"?uiText("security.vuln.value.not_listed"):uiText("security.vuln.value.unknown");
            const QString priority=d.at(10);
            const QString epss=d.at(7)=="not_scored"?uiText("security.vuln.value.not_scored"):d.at(7);
            const QStringList cells={d.at(0),d.at(1),kev,epss,uiText("security.vuln.priority."+priority)};
            for(int col=0;col<5;++col) {
                auto *item=new QTableWidgetItem(cells.at(col));
                item->setForeground(priority=="known_exploited"?QColor("#b91c1c"):
                    priority=="elevated"||priority=="moderate"?QColor("#c2410c"):QColor("#536176"));
                if(col==0) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                vulnTable->setItem(row,col,item);
            }
            ++row;
        }
        vulnPageLabel->setText(uiText("security.vuln.page")
            .arg(vulnTotal==0?QStringLiteral("0"):QString::number(vulnOffset+1),
                QString::number(vulnOffset+static_cast<size_t>(row)),QString::number(vulnTotal)));
        vulnPrevious->setEnabled(vulnOffset>0);
        vulnNext->setEnabled(vulnOffset+25<vulnTotal);
        if(row>0) { vulnTable->selectRow(0); showVulnerabilityDetail(0); }
        else {
            vulnDetailCve->setText(uiText("security.common.no_results"));
            vulnDetailPriority->setText(uiText("security.common.no_selection"));
            vulnDetailPackage->setText(uiText("security.vuln.package_empty"));
            vulnDetailDescription->setText(uiText("security.vuln.no_matches"));
            vulnDetailSource->setText("—"); vulnDetailInterpretation->setText("—");
        }
    }

    void showVulnerabilityDetail(int row) {
        if(row<0||row>=vulnRows.size()) return;
        const QStringList d=vulnRows.at(row);
        if(d.size()<13) return;
        vulnDetailCve->setText(d.at(0));
        vulnDetailPriority->setText(uiText("security.vuln.priority."+d.at(10)));
        vulnDetailPriority->setStyleSheet(d.at(10)=="known_exploited"?
            "background:#fee2e2;color:#b91c1c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":
            d.at(10)=="elevated"||d.at(10)=="moderate"?
            "background:#ffedd5;color:#c2410c;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;":
            "background:#dcfce7;color:#15803d;border-radius:5px;padding:5px 8px;font-size:9px;font-weight:700;");
        const QString kev=d.at(6)=="listed"?uiText("security.vuln.value.listed"):
            d.at(6)=="not_listed"?uiText("security.vuln.value.not_listed"):uiText("security.vuln.value.unknown");
        const QString epss=d.at(7)=="not_scored"?uiText("security.vuln.value.not_scored"):
            d.at(7)=="unknown"?uiText("security.vuln.value.unknown"):d.at(7);
        vulnDetailPackage->setText(uiText("security.vuln.package_detail")
            .arg(d.at(1),d.at(2),d.at(4),kev,epss,d.at(8),d.at(9)));
        vulnDetailDescription->setText(d.at(11)=="unknown"||d.at(11).isEmpty()?uiText("security.vuln.subject_unavailable"):d.at(11));
        vulnDetailSource->setText(uiText("security.vuln.source_detail")
            .arg(d.at(3),d.at(5),d.at(4),kev,epss,d.at(8),d.at(9)));
        vulnDetailInterpretation->setText(d.at(6)=="listed"?uiText("security.vuln.interpretation.kev"):d.at(7)!="unknown"&&d.at(7)!="not_scored"?uiText("security.vuln.interpretation.epss"):uiText("security.vuln.interpretation.vuxml"));
    }


    QWidget *firewallPage() {
        auto *page=new QWidget;
        auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,8,0,0); v->setSpacing(10);

        auto *status=panel(); auto *sv=new QVBoxLayout(status);
        sv->setContentsMargins(15,13,15,13); sv->setSpacing(5);
        sv->addWidget(label(uiText("firewall.state"),"font-size:10px;font-weight:800;color:#64748b;"));
        firewallStateValue=label(uiText("home.status_querying"),"font-size:24px;font-weight:800;color:#172338;");
        sv->addWidget(firewallStateValue);
        firewallStatusHint=label(uiText("firewall.querying_daemon"),"font-size:11px;color:#64748b;");
        firewallStatusHint->setWordWrap(true); sv->addWidget(firewallStatusHint);
        v->addWidget(status);

        auto *stats=new QGridLayout; stats->setSpacing(10);
        const auto addMetric=[&stats](const QString &heading,QLabel **value) {
            auto *card=panel(); auto *layout=new QVBoxLayout(card);
            layout->setContentsMargins(13,11,13,11); layout->setSpacing(5);
            layout->addWidget(label(heading,"font-size:9px;font-weight:750;color:#64748b;"));
            *value=label("—","font-size:22px;font-weight:800;color:#172338;");
            layout->addWidget(*value); stats->addWidget(card,0,stats->count());
        };
        addMetric(uiText("firewall.temporary_addresses"),&firewallTempValue);
        addMetric(uiText("firewall.permanent_addresses"),&firewallPermValue);
        v->addLayout(stats);

        auto *rules=panel(); auto *rv=new QVBoxLayout(rules);
        rv->setContentsMargins(15,12,15,12); rv->setSpacing(8);
        rv->addWidget(label(uiText("firewall.active_rules"),"font-size:10px;font-weight:800;color:#64748b;"));
        firewallRulesStatus=label(uiText("firewall.querying_rules"),"font-size:11px;color:#64748b;");
        firewallRulesStatus->setWordWrap(true); rv->addWidget(firewallRulesStatus);
        firewallRulesTable=new QTableWidget(0,7);
        firewallRulesTable->setHorizontalHeaderLabels({uiText("firewall.col_number"),uiText("firewall.col_action"),uiText("firewall.col_direction"),uiText("firewall.col_family"),uiText("firewall.col_packets"),uiText("firewall.col_bytes"),uiText("firewall.col_rule")});
        firewallRulesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        firewallRulesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        firewallRulesTable->setAlternatingRowColors(true);
        firewallRulesTable->verticalHeader()->setVisible(false);
        firewallRulesTable->horizontalHeader()->setStretchLastSection(true);
        firewallRulesTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        firewallRulesTable->setMinimumHeight(420);
        firewallRulesTable->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Expanding);
        rv->addWidget(firewallRulesTable,1);
        auto *rulePager=new QHBoxLayout;
        firewallRulesPrevious=new QPushButton(uiText("common.previous"));
        firewallRulesNext=new QPushButton(uiText("common.next"));
        firewallRulesPageLabel=label(uiText("common.page_unknown"),"font-size:10px;color:#64748b;");
        rulePager->addWidget(firewallRulesPrevious); rulePager->addWidget(firewallRulesPageLabel);
        rulePager->addWidget(firewallRulesNext); rulePager->addStretch();
        rv->addLayout(rulePager);
        QObject::connect(firewallRulesPrevious,&QPushButton::clicked,this,[this] {
            if(firewallRulesOffset>=25) { firewallRulesOffset-=25; refreshFirewallRules(); }
        });
        QObject::connect(firewallRulesNext,&QPushButton::clicked,this,[this] {
            if(firewallRulesOffset+25<firewallRulesTotal) { firewallRulesOffset+=25; refreshFirewallRules(); }
        });
        v->addWidget(rules);

        auto *note=panel(); auto *nv=new QVBoxLayout(note);
        nv->setContentsMargins(15,12,15,12);
        nv->addWidget(label(uiText("firewall.safe_reading"),"font-size:10px;font-weight:800;color:#64748b;"));
        auto *description=label(uiText("firewall.readonly_note"),"font-size:11px;color:#64748b;");
        description->setWordWrap(true); nv->addWidget(description);
        v->addWidget(note);
        return page;
    }

    void refreshFirewallRules() {
        firewallRulesStatus->setText(uiText("firewall.reading_rules"));
        requestIpc(QByteArray("PF_RULES_PAGE ")+QByteArray::number(firewallRulesOffset),
            [this](const QByteArray &line) {
                if(!line.startsWith("OK schema=1")) {
                    firewallRulesStatus->setText(uiText("firewall.daemon_error")+QString::fromUtf8(line).trimmed());
                    firewallRulesTable->setRowCount(0);
                    firewallRulesPageLabel->setText(uiText("common.page_unknown"));
                    firewallRulesPrevious->setEnabled(false);
                    firewallRulesNext->setEnabled(false);
                    return;
                }
                const auto x=ipcFields(line);
                bool totalOk=false,offsetOk=false,countOk=false;
                const qulonglong total=x.value("rules_total").toULongLong(&totalOk);
                const qulonglong offset=x.value("rules_offset").toULongLong(&offsetOk);
                const qulonglong count=x.value("rules_count").toULongLong(&countOk);
                if(!totalOk||!offsetOk||!countOk||count>25) {
                    firewallRulesStatus->setText(uiText("firewall.invalid_rules_response"));
                    firewallRulesTable->setRowCount(0);
                    firewallRulesPrevious->setEnabled(false);
                    firewallRulesNext->setEnabled(false);
                    return;
                }
                const QByteArray payload=QByteArray::fromBase64(x.value("rules_b64").toLatin1());
            const QList<QByteArray> records=payload.split(char(10));
                firewallRulesTable->setRowCount(0);
                size_t added=0;
                for(const QByteArray &record:records) {
                    if(record.isEmpty()) continue;
                    const QList<QByteArray> fields=record.split('|');
                    if(fields.size()!=7||added>=count) continue;
                    const int row=firewallRulesTable->rowCount();
                    firewallRulesTable->insertRow(row);
                    for(int col=0;col<7;col++) {
                        auto *item=new QTableWidgetItem(QString::fromUtf8(fields.at(col)));
                        if(col==0||col==4||col==5) item->setTextAlignment(Qt::AlignRight|Qt::AlignVCenter);
                        firewallRulesTable->setItem(row,col,item);
                    }
                    ++added;
                }
                if(added!=count) {
                    firewallRulesStatus->setText(uiText("firewall.parse_rules_error"));
                    firewallRulesTable->setRowCount(0);
                    firewallRulesPrevious->setEnabled(false);
                    firewallRulesNext->setEnabled(false);
                    return;
                }
                firewallRulesOffset=static_cast<size_t>(offset);
                firewallRulesTotal=static_cast<size_t>(total);
                firewallRulesStatus->setText(total==0?uiText("firewall.no_rules"):
                    uiText("firewall.rules_loaded").arg(total));
                firewallRulesPageLabel->setText(total==0?uiText("common.page_zero"):
                    uiText("common.page_of").arg(offset/25+1).arg((total+24)/25));
                firewallRulesPrevious->setEnabled(offset>0);
                firewallRulesNext->setEnabled(x.value("rules_next")=="more");
            },32768);
    }

    void refreshFirewallPage() {
        firewallStateValue->setText(uiText("home.status_querying"));
        firewallTempValue->setText("—"); firewallPermValue->setText("—");
        firewallStatusHint->setText(uiText("firewall.querying_daemon"));
        requestIpc("STATUS",[this](const QByteArray &line) {
            if(!line.startsWith("OK schema=1")) {
                firewallStateValue->setText(uiText("common.unavailable_upper"));
                firewallStatusHint->setText(uiText("firewall.daemon_error")+QString::fromUtf8(line).trimmed());
                firewallRulesStatus->setText(uiText("firewall.no_daemon_rules"));
                firewallRulesTable->setRowCount(0);
                firewallRulesPrevious->setEnabled(false); firewallRulesNext->setEnabled(false);
                return;
            }
            const auto x=ipcFields(line);
            const QString pf=x.value("pf","not-configured");
            firewallStateValue->setText(pf=="enabled"?uiText("firewall.active"):pf=="disabled"?uiText("firewall.disabled"):
                pf=="unavailable"?uiText("common.unavailable_upper"):uiText("firewall.not_configured"));
            firewallStatusHint->setText(pf=="enabled"?uiText("firewall.kernel_enabled"):
                pf=="disabled"?uiText("firewall.kernel_disabled"):
                uiText("firewall.state_unknown"));
            firewallTempValue->setText(x.value("pf_temp_entries","—"));
            firewallPermValue->setText(x.value("pf_perm_entries","—"));
            if(pf=="enabled") refreshFirewallRules();
            else {
                firewallRulesStatus->setText(pf=="disabled"?uiText("firewall.disabled_no_rules"):
                    uiText("firewall.cannot_query_rules"));
                firewallRulesTable->setRowCount(0);
                firewallRulesPageLabel->setText(uiText("common.page_unknown"));
                firewallRulesPrevious->setEnabled(false); firewallRulesNext->setEnabled(false);
            }
        });
    }

    QWidget *servicesDemoPage() {
        auto *page = new QWidget;
        auto *root = new QVBoxLayout(page);
        root->setContentsMargins(0,0,0,0);
        root->setSpacing(10);

        auto *banner = panel();
        auto *bannerLayout = new QHBoxLayout(banner);
        bannerLayout->setContentsMargins(14,9,14,9);
        servicesStatusLabel = label(uiText("services.status.readonly"),
            "background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;");
        bannerLayout->addWidget(servicesStatusLabel);
        servicesBannerText = label(uiText("services.status.initial_query"),
            "font-size:10px;color:#64748b;");
        bannerLayout->addWidget(servicesBannerText,1);
        root->addWidget(banner);

        auto *tabs = new QTabWidget;
        servicesTabs=tabs;
        tabs->setDocumentMode(true);
        tabs->setMovable(false);
        tabs->setAutoFillBackground(true);
        tabs->setStyleSheet(R"(
            QTabWidget {
                background:#f4f6fa;
            }
            QTabWidget::pane {
                background:#f4f6fa;
                border:0;
                top:-1px;
            }
            QTabBar {
                background:#f4f6fa;
            }
            QTabBar::tab-bar {
                background:#f4f6fa;
            }
            QTabBar::tab {
                background:#e9eef5;
                color:#536176;
                border:1px solid #dfe6ef;
                border-bottom:0;
                border-top-left-radius:7px;
                border-top-right-radius:7px;
                padding:8px 18px;
                margin-right:4px;
                font-size:11px;
                font-weight:650;
            }
            QTabBar::tab:selected {
                background:#ffffff;
                color:#1d4ed8;
                border-color:#dfe6ef;
            }
            QTabBar::tab:hover:!selected {
                background:#f8fafc;
            }
        )");

        // RESUMEN
        auto *summary = new QWidget;
        auto *sv = new QVBoxLayout(summary);
        sv->setContentsMargins(0,8,0,0);
        sv->setSpacing(12);
        auto *metrics = new QGridLayout;
        metrics->setSpacing(9);
        const QStringList metricNames = {uiText("services.metric.detected"),uiText("services.metric.running"),uiText("services.metric.stopped"),uiText("services.metric.autostart")};
        const QStringList metricValues = {"—","—","—","—"};
        const QStringList metricHints = {uiText("services.metric.waiting"),uiText("services.metric.waiting"),uiText("services.metric.waiting"),uiText("services.metric.waiting")};
        for (int i=0;i<metricNames.size();++i) {
            auto *card=panel(); auto *cv=new QVBoxLayout(card);
            cv->setContentsMargins(13,10,13,10); cv->setSpacing(4);
            cv->addWidget(label(metricNames.at(i),"font-size:9px;font-weight:750;color:#64748b;"));
            servicesMetricValues[i]=label(metricValues.at(i),"font-size:23px;font-weight:800;color:#172338;");
            servicesMetricHints[i]=label(metricHints.at(i),"font-size:9px;color:#94a3b8;");
            cv->addWidget(servicesMetricValues[i]);
            cv->addWidget(servicesMetricHints[i]);
            metrics->addWidget(card,0,i);
        }
        sv->addLayout(metrics);

        auto *charts = new QGridLayout;
        charts->setSpacing(10);
        auto *statePanel=panel(); auto *stateLayout=new QVBoxLayout(statePanel);
        stateLayout->setContentsMargins(14,12,14,12); stateLayout->setSpacing(9);
        stateLayout->addWidget(label(uiText("services.summary.states"),"font-size:10px;font-weight:800;color:#334155;"));
        const QStringList stateNames={uiText("security.common.running"),uiText("services.state.stopped"),uiText("services.state.unknown")};
        const QStringList stateCounts={"0","0","0"};
        const QStringList stateColors={"#16a34a","#dc8b24","#94a3b8"};
        for(int i=0;i<stateNames.size();++i) {
            auto *line=new QHBoxLayout;
            line->addWidget(label(stateNames.at(i),"font-size:10px;color:#64748b;"),1);
            auto *bar=new QProgressBar; bar->setRange(0,12); bar->setValue(stateCounts.at(i).toInt());
            bar->setTextVisible(false); bar->setFixedHeight(10);
            bar->setStyleSheet(QString("QProgressBar{background:#edf1f5;border:0;border-radius:5px;} QProgressBar::chunk{background:%1;border-radius:5px;}").arg(stateColors.at(i)));
            servicesStateBars[i]=bar;
            line->addWidget(bar,2);
            servicesStateValues[i]=label(stateCounts.at(i),"font-size:10px;font-weight:750;color:#334155;");
            line->addWidget(servicesStateValues[i]);
            stateLayout->addLayout(line);
        }
        auto *startupPanel=panel(); auto *startupLayout=new QVBoxLayout(startupPanel);
        startupLayout->setContentsMargins(14,12,14,12); startupLayout->setSpacing(9);
        startupLayout->addWidget(label(uiText("services.summary.startup"),"font-size:10px;font-weight:800;color:#334155;"));
        const QStringList startupNames={uiText("services.startup.enabled"),uiText("services.startup.disabled"),uiText("services.startup.manual")};
        const QStringList startupCounts={"0","0","0"};
        const QStringList startupColors={"#2563eb","#94a3b8","#d97706"};
        for(int i=0;i<startupNames.size();++i) {
            auto *line=new QHBoxLayout;
            line->addWidget(label(startupNames.at(i),"font-size:10px;color:#64748b;"),1);
            auto *bar=new QProgressBar; bar->setRange(0,12); bar->setValue(startupCounts.at(i).toInt());
            bar->setTextVisible(false); bar->setFixedHeight(10);
            bar->setStyleSheet(QString("QProgressBar{background:#edf1f5;border:0;border-radius:5px;} QProgressBar::chunk{background:%1;border-radius:5px;}").arg(startupColors.at(i)));
            servicesStartupBars[i]=bar;
            line->addWidget(bar,2);
            servicesStartupValues[i]=label(startupCounts.at(i),"font-size:10px;font-weight:750;color:#334155;");
            line->addWidget(servicesStartupValues[i]);
            startupLayout->addLayout(line);
        }
        charts->addWidget(statePanel,0,0);
        charts->addWidget(startupPanel,0,1);
        sv->addLayout(charts);

        auto *resourcePanels=new QHBoxLayout;
        resourcePanels->setSpacing(10);
        auto *resourceChartPanel=panel();
        auto *resourceChartLayout=new QVBoxLayout(resourceChartPanel);
        resourceChartLayout->setContentsMargins(14,12,14,12);
        resourceChartLayout->setSpacing(7);
        resourceChartLayout->addWidget(label(uiText("services.summary.cpu_top"),"font-size:10px;font-weight:800;color:#334155;"));
        for(int i=0;i<5;i++) {
            auto *resourceRow=new QHBoxLayout;
            servicesResourceChartNames[i]=label(uiText("reputation.common.no_data_es"),"font-size:9px;color:#64748b;");
            servicesResourceChartNames[i]->setMinimumWidth(92);
            resourceRow->addWidget(servicesResourceChartNames[i]);
            servicesResourceBars[i]=new QProgressBar;
            servicesResourceBars[i]->setRange(0,100);
            servicesResourceBars[i]->setValue(0);
            servicesResourceBars[i]->setTextVisible(false);
            servicesResourceBars[i]->setFixedHeight(9);
            servicesResourceBars[i]->setStyleSheet("QProgressBar{background:#edf1f5;border:0;border-radius:4px;} QProgressBar::chunk{background:#2563eb;border-radius:4px;}");
            resourceRow->addWidget(servicesResourceBars[i],1);
            resourceChartLayout->addLayout(resourceRow);
        }
        auto *resourceListPanel=panel();
        auto *resourceListLayout=new QVBoxLayout(resourceListPanel);
        resourceListLayout->setContentsMargins(14,12,14,12);
        resourceListLayout->setSpacing(7);
        resourceListLayout->addWidget(label(uiText("services.summary.resource_by_service"),"font-size:10px;font-weight:800;color:#334155;"));
        for(int i=0;i<5;i++) {
            auto *resourceRow=new QHBoxLayout;
            servicesResourceListNames[i]=label(uiText("reputation.common.no_data_es"),"font-size:9px;color:#64748b;");
            servicesResourceListValues[i]=label(uiText("services.summary.cpu_ram_empty"),"font-size:9px;font-weight:700;color:#334155;");
            resourceRow->addWidget(servicesResourceListNames[i],1);
            resourceRow->addWidget(servicesResourceListValues[i]);
            resourceListLayout->addLayout(resourceRow);
        }
        resourcePanels->addWidget(resourceChartPanel,1);
        resourcePanels->addWidget(resourceListPanel,1);
        sv->addLayout(resourcePanels);
        servicesResourceNote=label(uiText("services.summary.resource_note"),
            "font-size:9px;color:#94a3b8;");
        servicesResourceNote->setWordWrap(true);
        sv->addWidget(servicesResourceNote);

        auto *summaryNote=panel(); auto *sn=new QVBoxLayout(summaryNote);
        sn->setContentsMargins(13,10,13,10); sn->setSpacing(3);
        sn->addWidget(label(uiText("services.summary.reading_title"),"font-size:9px;font-weight:800;color:#64748b;"));
        auto *snText=label(uiText("services.summary.reading_note"),
            "font-size:10px;color:#64748b;");
        snText->setWordWrap(true); sn->addWidget(snText);
        sv->addWidget(summaryNote);
        sv->addStretch(1);
        tabs->addTab(summary,tabIcon(QStyle::SP_ComputerIcon,QColor("#2563eb")),uiText("services.tab.summary"));

        // INVENTARIO
        auto *inventory=new QWidget;
        auto *iv=new QVBoxLayout(inventory);
        iv->setContentsMargins(0,8,0,0); iv->setSpacing(8);
        auto *inventoryHead=new QHBoxLayout;
        inventoryHead->addWidget(label(uiText("services.inventory.title"),"font-size:10px;font-weight:800;color:#334155;"));
        inventoryHead->addStretch();
        servicesInventoryCount=label(uiText("services.inventory.querying"),"font-size:9px;color:#94a3b8;");
        inventoryHead->addWidget(servicesInventoryCount);
        iv->addLayout(inventoryHead);
        auto *inventoryFilters=new QHBoxLayout;
        inventoryFilters->setSpacing(7);
        servicesSearch=new QLineEdit;
        servicesSearch->setPlaceholderText(uiText("services.inventory.search"));
        inventoryFilters->addWidget(servicesSearch,2);
        servicesStateFilter=new QComboBox;
        servicesStateFilter->addItems({uiText("services.filter.all_states"),uiText("services.state.running_upper"),uiText("services.state.stopped_upper"),uiText("services.state.unknown_upper")});
        inventoryFilters->addWidget(servicesStateFilter,1);
        servicesStartupFilter=new QComboBox;
        servicesStartupFilter->addItems({uiText("services.filter.all_startup"),uiText("services.startup.enabled_upper"),uiText("services.startup.disabled_upper"),uiText("services.startup.manual_upper")});
        inventoryFilters->addWidget(servicesStartupFilter,1);
        servicesOriginFilter=new QComboBox;
        servicesOriginFilter->addItems({uiText("services.filter.all_origins"),uiText("services.origin.system"),uiText("services.origin.third_party"),uiText("services.origin.unknown")});
        inventoryFilters->addWidget(servicesOriginFilter,1);
        auto *clearInventoryFilters=new QPushButton(uiText("services.filter.clear"));
        clearInventoryFilters->setObjectName("quick");
        inventoryFilters->addWidget(clearInventoryFilters);
        iv->addLayout(inventoryFilters);
        servicesTable=new QTableWidget(0,6);
        auto *table=servicesTable;
        table->setHorizontalHeaderLabels({uiText("services.col.service"),uiText("services.col.state"),uiText("services.col.startup"),uiText("services.col.origin"),uiText("services.col.pid"),uiText("services.col.description")});
        table->verticalHeader()->setVisible(false);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setAlternatingRowColors(true);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setStretchLastSection(true);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setAlternatingRowColors(true);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setStretchLastSection(true);
        iv->addWidget(table,1);
        servicesInventoryNote=label(uiText("services.inventory.note"),
            "font-size:9px;color:#94a3b8;");
        iv->addWidget(servicesInventoryNote);
        tabs->addTab(inventory,tabIcon(QStyle::SP_FileIcon,QColor("#0f766e")),uiText("services.tab.inventory"));
        QObject::connect(servicesSearch,&QLineEdit::textChanged,this,[this] {
            filterServicesInventory();
        });
        QObject::connect(servicesStateFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            filterServicesInventory();
        });
        QObject::connect(servicesStartupFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            filterServicesInventory();
        });
        QObject::connect(servicesOriginFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            filterServicesInventory();
        });
        QObject::connect(clearInventoryFilters,&QPushButton::clicked,this,[this] {
            servicesSearch->clear();
            servicesStateFilter->setCurrentIndex(0);
            servicesStartupFilter->setCurrentIndex(0);
            servicesOriginFilter->setCurrentIndex(0);
        });

        // ACTIVIDAD
        auto *activity=new QWidget;
        auto *av=new QVBoxLayout(activity);
        av->setContentsMargins(0,8,0,0); av->setSpacing(10);
        av->addWidget(label(uiText("services.activity.title"),"font-size:10px;font-weight:800;color:#334155;"));
        auto *activityMetrics=new QGridLayout; activityMetrics->setSpacing(9);
        const QStringList activityNames={uiText("services.activity.starts"),uiText("services.activity.stops"),uiText("services.activity.changes")};
        servicesActivityStarts=label("0","font-size:20px;font-weight:800;color:#172338;");
        servicesActivityStops=label("0","font-size:20px;font-weight:800;color:#172338;");
        servicesActivityChanges=label("0","font-size:20px;font-weight:800;color:#172338;");
        QLabel *activityValues[]={servicesActivityStarts,servicesActivityStops,servicesActivityChanges};
        for(int i=0;i<3;++i) {
            auto *card=panel(); auto *cv=new QVBoxLayout(card);
            cv->setContentsMargins(12,9,12,9); cv->setSpacing(3);
            cv->addWidget(label(activityNames.at(i),"font-size:9px;font-weight:750;color:#64748b;"));
            cv->addWidget(activityValues[i]);
            activityMetrics->addWidget(card,0,i);
        }
        av->addLayout(activityMetrics);
        av->addWidget(label(uiText("services.activity.current_title"),"font-size:10px;font-weight:800;color:#334155;"));
        servicesActivityCurrentSummary=label(uiText("services.activity.waiting"),
            "font-size:9px;color:#94a3b8;");
        av->addWidget(servicesActivityCurrentSummary);
        servicesActivityCurrentTable=new QTableWidget(0,4);
        servicesActivityCurrentTable->setHorizontalHeaderLabels({uiText("services.col.service"),uiText("services.col.current_state"),uiText("services.col.pid"),uiText("services.col.startup")});
        servicesActivityCurrentTable->verticalHeader()->setVisible(false);
        servicesActivityCurrentTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        servicesActivityCurrentTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        servicesActivityCurrentTable->setAlternatingRowColors(true);
        servicesActivityCurrentTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        servicesActivityCurrentTable->setMinimumHeight(150);
        av->addWidget(servicesActivityCurrentTable,2);
        av->addWidget(label(uiText("services.activity.observed_history"),"font-size:10px;font-weight:800;color:#334155;"));
        servicesActivityTable=new QTableWidget(0,4);
        servicesActivityTable->setHorizontalHeaderLabels({uiText("services.col.time"),uiText("services.col.service"),uiText("services.col.event"),uiText("security.integrity.col.result")});
        servicesActivityTable->verticalHeader()->setVisible(false);
        servicesActivityTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        servicesActivityTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        servicesActivityTable->setAlternatingRowColors(true);
        servicesActivityTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        servicesActivityTable->setMinimumHeight(130);
        av->addWidget(servicesActivityTable,2);
        servicesActivitySummary=label(uiText("services.activity.note"),
            "font-size:9px;color:#94a3b8;");
        servicesActivitySummary->setWordWrap(true); av->addWidget(servicesActivitySummary);
        loadServicesActivity();
        tabs->addTab(activity,tabIcon(QStyle::SP_BrowserReload,QColor("#7c3aed")),uiText("services.tab.activity"));

        // DEPENDENCIAS
        auto *dependencies=new QWidget;
        auto *dv=new QVBoxLayout(dependencies);
        dv->setContentsMargins(0,8,0,0); dv->setSpacing(9);
        dv->addWidget(label(uiText("services.dependencies.title"),"font-size:10px;font-weight:800;color:#334155;"));
        servicesDependenciesSearch=new QLineEdit;
        servicesDependenciesSearch->setPlaceholderText(uiText("services.dependencies.search"));
        servicesDependenciesSearch->setClearButtonEnabled(true);
        servicesDependenciesOriginFilter=new QComboBox;
        servicesDependenciesOriginFilter->addItem(uiText("services.filter.all_origins"),"all");
        servicesDependenciesOriginFilter->addItem(uiText("services.origin.system"),"system");
        servicesDependenciesOriginFilter->addItem(uiText("services.origin.third_party"),"third-party");
        servicesDependenciesExpandToggle=new QPushButton(uiText("services.dependencies.expand_all"));
        servicesDependenciesExpandToggle->setCheckable(true);
        servicesDependenciesExpandToggle->setCursor(Qt::PointingHandCursor);
        auto *dependencyControls=new QHBoxLayout;
        dependencyControls->setSpacing(8);
        dependencyControls->addWidget(servicesDependenciesSearch,1);
        dependencyControls->addWidget(servicesDependenciesOriginFilter);
        dependencyControls->addWidget(servicesDependenciesExpandToggle);
        dv->addLayout(dependencyControls);
        servicesDependenciesTree=new QTreeWidget;
        servicesDependenciesTree->setColumnCount(2);
        servicesDependenciesTree->setHeaderLabels({uiText("services.col.service"),uiText("services.dependencies.relation")});
        servicesDependenciesTree->setEditTriggers(QAbstractItemView::NoEditTriggers);
        servicesDependenciesTree->setSelectionBehavior(QAbstractItemView::SelectRows);
        servicesDependenciesTree->setSelectionMode(QAbstractItemView::SingleSelection);
        servicesDependenciesTree->setAlternatingRowColors(true);
        servicesDependenciesTree->setUniformRowHeights(true);
        servicesDependenciesTree->setAnimated(true);
        servicesDependenciesTree->setIndentation(20);
        servicesDependenciesTree->header()->setSectionResizeMode(0,QHeaderView::Stretch);
        servicesDependenciesTree->header()->setSectionResizeMode(1,QHeaderView::ResizeToContents);
        dv->addWidget(servicesDependenciesTree,1);
        QObject::connect(servicesDependenciesSearch,&QLineEdit::textChanged,this,[this] {
            filterServicesDependencies();
        });
        QObject::connect(servicesDependenciesOriginFilter,qOverload<int>(&QComboBox::currentIndexChanged),this,[this] {
            filterServicesDependencies();
        });
        QObject::connect(servicesDependenciesExpandToggle,&QPushButton::toggled,this,[this](bool expanded) {
            if(!servicesDependenciesTree||!servicesDependenciesExpandToggle) return;
            if(expanded) {
                servicesDependenciesTree->expandAll();
                servicesDependenciesExpandToggle->setText(uiText("services.dependencies.collapse_all"));
            } else {
                servicesDependenciesTree->collapseAll();
                servicesDependenciesExpandToggle->setText(uiText("services.dependencies.expand_all"));
            }
        });
        auto *depNote=panel(); auto *dn=new QVBoxLayout(depNote);
        dn->setContentsMargins(13,10,13,10); dn->setSpacing(3);
        dn->addWidget(label(uiText("services.dependencies.note_title"),"font-size:9px;font-weight:800;color:#64748b;"));
        auto *depText=label(uiText("services.dependencies.note"),
            "font-size:10px;color:#64748b;");
        depText->setWordWrap(true); dn->addWidget(depText);
        dv->addWidget(depNote);
        tabs->addTab(dependencies,tabIcon(QStyle::SP_DirLinkIcon,QColor("#475569")),uiText("services.tab.dependencies"));
        loadServicesDependencies();
        root->addWidget(tabs,1);
        return page;
    }

    void filterServicesInventory() {
        if(!servicesTable||!servicesSearch||!servicesStateFilter||
           !servicesStartupFilter||!servicesOriginFilter) return;
        const QString query=servicesSearch->text().trimmed();
        const QString state=servicesStateFilter->currentIndex()==0?
            QString():servicesStateFilter->currentText();
        const QString startup=servicesStartupFilter->currentIndex()==0?
            QString():servicesStartupFilter->currentText();
        const QString origin=servicesOriginFilter->currentIndex()==0?
            QString():servicesOriginFilter->currentText();
        int visible=0;
        for(int row=0;row<servicesTable->rowCount();++row) {
            QString joined;
            for(int col=0;col<servicesTable->columnCount();++col) {
                const auto *item=servicesTable->item(row,col);
                if(item) joined+=item->text()+" ";
            }
            bool match=query.isEmpty()||joined.contains(query,Qt::CaseInsensitive);
            const auto *stateItem=servicesTable->item(row,1);
            const auto *startupItem=servicesTable->item(row,2);
            const auto *originItem=servicesTable->item(row,3);
            if(!state.isEmpty()&&(!stateItem||stateItem->text()!=state)) match=false;
            if(!startup.isEmpty()&&(!startupItem||startupItem->text()!=startup)) match=false;
            if(!origin.isEmpty()&&(!originItem||originItem->text()!=origin)) match=false;
            servicesTable->setRowHidden(row,!match);
            if(match) ++visible;
        }
        servicesInventoryCount->setText(uiText("services.inventory.visible_count").arg(visible)
            .arg(servicesTable->rowCount()));
    }

    void updateServicesActivitySnapshot(const QList<QByteArray> &records) {
        if(!servicesActivityCurrentTable) return;
        servicesActivityCurrentTable->setRowCount(0);
        int running=0,stopped=0,unknown=0;
        for(const QByteArray &record:records) {
            const QList<QByteArray> fields=record.split('|');
            if(fields.size()!=9) continue;
            const QString name=QString::fromUtf8(fields.at(0));
            const QString state=QString::fromUtf8(fields.at(1));
            const QString pid=QString::fromUtf8(fields.at(4));
            const QString startup=QString::fromUtf8(fields.at(2));
            if(state=="running") ++running;
            else if(state=="stopped") ++stopped;
            else ++unknown;
            const int row=servicesActivityCurrentTable->rowCount();
            servicesActivityCurrentTable->insertRow(row);
            const QString stateText=state=="running"?uiText("services.state.running_upper"):
                state=="stopped"?uiText("services.state.stopped_upper"):uiText("services.state.unknown_upper");
            const QString startupText=startup=="enabled"?uiText("services.startup.enabled_upper"):
                startup=="disabled"?uiText("services.startup.disabled_upper"):uiText("services.startup.manual_upper");
            const QString values[]={name,stateText,pid=="-"?"—":pid,startupText};
            for(int col=0;col<4;++col) {
                auto *item=new QTableWidgetItem(values[col]);
                if(col==0||col==2)
                    item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                if(col==1)
                    item->setForeground(stateText==uiText("services.state.running_upper")?QColor("#15803d"):
                        stateText==uiText("services.state.stopped_upper")?QColor("#b45309"):QColor("#64748b"));
                servicesActivityCurrentTable->setItem(row,col,item);
            }
        }
        servicesActivityCurrentSummary->setText(
            uiText("services.activity.snapshot").arg(servicesActivityCurrentTable->rowCount()).arg(running).arg(stopped).arg(unknown)
            .arg(QDateTime::currentDateTime().toString("HH:mm:ss")));
    }

    void filterServicesDependencies() {
        if(!servicesDependenciesTree||!servicesDependenciesSearch||
           !servicesDependenciesOriginFilter) return;
        const QString query=servicesDependenciesSearch->text().trimmed();
        const QString origin=servicesDependenciesOriginFilter->currentData().toString();
        std::function<bool(QTreeWidgetItem*,bool)> applyFilter =
            [&](QTreeWidgetItem *item,bool inheritedMatch) {
                bool ownMatch=inheritedMatch;
                if(!ownMatch && !query.isEmpty()) {
                    ownMatch=item->text(0).contains(query,Qt::CaseInsensitive)||
                             item->text(1).contains(query,Qt::CaseInsensitive);
                }
                bool descendantMatch=false;
                for(int i=0;i<item->childCount();++i)
                    descendantMatch=applyFilter(item->child(i),ownMatch)||descendantMatch;
                const bool searchVisible=query.isEmpty()||ownMatch||descendantMatch;
                const bool originVisible=item->parent()!=nullptr || origin=="all" ||
                    item->data(0,Qt::UserRole+1).toString()==origin;
                const bool visible=searchVisible&&originVisible;
                item->setHidden(!visible);
                return visible;
            };
        for(int i=0;i<servicesDependenciesTree->topLevelItemCount();++i)
            applyFilter(servicesDependenciesTree->topLevelItem(i),false);
    }

    void loadServicesDependencies() {
        if(!servicesDependenciesTree) return;
        servicesDependenciesTree->clear();
        requestIpc("SERVICE_DEPENDENCIES_PAGE 0",[this](const QByteArray &line) {
            if(!line.startsWith("OK schema=1")) {
                auto *error=new QTreeWidgetItem(servicesDependenciesTree);
                error->setText(0,uiText("home.no_data"));
                error->setText(1,QString::fromUtf8(line).trimmed());
                return;
            }
            const auto fields=ipcFields(line);
            const QByteArray payload=QByteArray::fromBase64(fields.value("dep_b64").toLatin1());
            if(payload.isEmpty() && fields.value("dep_total").toInt()>0) {
                auto *error=new QTreeWidgetItem(servicesDependenciesTree);
                error->setText(0,uiText("home.no_data"));
                error->setText(1,uiText("services.error.daemon_incomplete"));
                return;
            }
            const QList<QByteArray> records=payload.split(char(10));
            for(const QByteArray &record:records) {
                if(record.isEmpty()) continue;
                const QList<QByteArray> columns=record.split('|');
                if(columns.size()!=5) continue;
                const QString serviceName=QString::fromUtf8(columns.at(0));
                const QString origin=columns.at(1)=="system"?"system":"third-party";
                const QString service=serviceName+(origin=="system"?" [system]":" [third-party]");
                const QStringList requireList=columns.at(2).isEmpty()?QStringList():
                    QString::fromUtf8(columns.at(2)).split(',');
                const QStringList befores=columns.at(3).isEmpty()?QStringList():
                    QString::fromUtf8(columns.at(3)).split(',');
                const QStringList keywords=columns.at(4).isEmpty()?QStringList():
                    QString::fromUtf8(columns.at(4)).split(',');

                auto *serviceNode=new QTreeWidgetItem(servicesDependenciesTree);
                serviceNode->setText(0,service);
                serviceNode->setText(1,"—");
                serviceNode->setData(0,Qt::UserRole,serviceName);
                serviceNode->setData(0,Qt::UserRole+1,origin);

                auto addGroup=[serviceNode](const QString &name,const QStringList &values) {
                    if(values.isEmpty()) return;
                    auto *group=new QTreeWidgetItem(serviceNode);
                    group->setText(0,name);
                    group->setText(1,QString::number(values.size()));
                    for(const QString &value:values) {
                        auto *item=new QTreeWidgetItem(group);
                        item->setText(0,value);
                        item->setText(1,uiText("services.dependencies.declared"));
                    }
                };
                addGroup("REQUIRE",requireList);
                addGroup("BEFORE",befores);
                addGroup("KEYWORD",keywords);
                if(requireList.isEmpty() && befores.isEmpty() && keywords.isEmpty()) {
                    auto *empty=new QTreeWidgetItem(serviceNode);
                    empty->setText(0,uiText("services.dependencies.none"));
                }
                serviceNode->setExpanded(true);
            }
            if(servicesDependenciesTree->topLevelItemCount()==0) {
                auto *empty=new QTreeWidgetItem(servicesDependenciesTree);
                empty->setText(0,uiText("home.no_data"));
                empty->setText(1,uiText("services.dependencies.none"));
            }
        });
    }

    void loadServicesActivity() {
        if(!servicesActivityTable) return;
        QSettings settings("AirBotz","AirBotz");
        const QStringList saved=settings.value("services/activity_events").toStringList();
        servicesActivityTable->setRowCount(0);
        int starts=0,stops=0,changes=0;
        for(auto it=saved.crbegin();it!=saved.crend();++it) {
            const QStringList fields=it->split('\t');
            if(fields.size()!=4) continue;
            const int row=servicesActivityTable->rowCount();
            servicesActivityTable->insertRow(row);
            for(int col=0;col<4;++col)
                servicesActivityTable->setItem(row,col,new QTableWidgetItem(fields.at(col)));
            if(fields.at(2)=="INICIO" || fields.at(2)=="INICIO DE JAIL") ++starts;
            else if(fields.at(2)=="DETENCIÓN" || fields.at(2)=="DETENCIÓN DE JAIL") ++stops;
            else ++changes;
        }
        servicesActivityStarts->setText(QString::number(starts));
        servicesActivityStops->setText(QString::number(stops));
        servicesActivityChanges->setText(QString::number(changes));
        servicesActivitySummary->setText(uiText("services.activity.history_summary")
            .arg(servicesActivityTable->rowCount()));
    }

    void updateServicesActivity(const QList<QByteArray> &records) {
        QSettings settings("AirBotz","AirBotz");
        QStringList events=settings.value("services/activity_events").toStringList();
        settings.beginGroup("services/activity_states");

        QHash<QString,AirBotzServiceActivity::State> states;
        const QStringList savedNames=settings.childKeys();
        for(const QString &name:savedNames) {
            const QStringList fields=settings.value(name).toString().split('|');
            if(fields.size()!=2) continue;
            const QString status=fields.at(0);
            if(status!="running" && status!="stopped" && status!="unknown")
                continue;
            states.insert(name,AirBotzServiceActivity::State{
                status,fields.at(1),status!="unknown"});
        }

        QList<AirBotzServiceActivity::Event> detected;
        if(!AirBotzServiceActivity::process(states,records,detected)) {
            settings.endGroup();
            return;
        }

        for(auto it=states.cbegin();it!=states.cend();++it) {
            settings.setValue(it.key(),it.value().status+"|"+it.value().pid);
        }
        settings.endGroup();

        for(const auto &event:detected) {
            events.append(QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss")
                +"\t"+event.name+"\t"+event.type+"\t"+event.result);
        }
        if(!detected.isEmpty()) {
            while(events.size()>500) events.removeFirst();
            settings.setValue("services/activity_events",events);
            loadServicesActivity();
        }
    }

    void updateJailsActivity(const QList<QByteArray> &records) {
        QSettings settings("AirBotz","AirBotz");
        QStringList events=settings.value("services/activity_events").toStringList();
        settings.beginGroup("services/jail_activity_states");

        QHash<QString,AirBotzJailActivity::State> states;
        const QStringList savedNames=settings.childKeys();
        for(const QString &name:savedNames) {
            const QStringList fields=settings.value(name).toString().split('\t');
            if(fields.size()!=2 && fields.size()!=3) continue;
            AirBotzJailActivity::State state;
            state.path=fields.at(0);
            state.jid=fields.at(1);
            state.active=fields.size()==2 || fields.at(2)!="0";
            states.insert(name,state);
        }

        QList<AirBotzJailActivity::Event> detected;
        if(!AirBotzJailActivity::process(states,records,detected)) {
            settings.endGroup();
            return;
        }

        for(auto it=states.cbegin();it!=states.cend();++it) {
            settings.setValue(it.key(),it.value().path+"\t"+it.value().jid+
                (it.value().active?"\t1":"\t0"));
        }
        settings.endGroup();

        for(const auto &event:detected) {
            events.append(QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss")
                +"\t"+event.name+"\t"+event.type+"\t"+event.result);
        }
        if(!detected.isEmpty()) {
            while(events.size()>500) events.removeFirst();
            settings.setValue("services/activity_events",events);
            loadServicesActivity();
        }
    }

    void refreshServicesPage() {
        if(!servicesTable || !servicesStatusLabel) return;
        servicesStatusLabel->setText(uiText("home.status_querying"));
        servicesBannerText->setText(uiText("services.status.querying"));
        requestIpc("SERVICES_PAGE",[this](const QByteArray &line) {
            if(!line.startsWith("OK schema=1")) {
                servicesStatusLabel->setText(uiText("home.no_data"));
                servicesBannerText->setText(QString::fromUtf8(line).trimmed());
                servicesInventoryCount->setText(uiText("services.inventory.unavailable"));
                servicesInventoryNote->setText(uiText("services.error.daemon_incomplete"));
                servicesTable->setRowCount(0);
                for(int i=0;i<4;i++) {
                    servicesMetricValues[i]->setText("—");
                    servicesMetricHints[i]->setText(uiText("services.common.unavailable"));
                }
                for(int i=0;i<3;i++) {
                    servicesStateValues[i]->setText("—");
                    servicesStartupValues[i]->setText("—");
                    servicesStateBars[i]->setValue(0);
                    servicesStartupBars[i]->setValue(0);
                }
                for(int i=0;i<5;i++) {
                    servicesResourceChartNames[i]->setText(uiText("reputation.common.no_data_es"));
                    servicesResourceBars[i]->setValue(0);
                    servicesResourceListNames[i]->setText(uiText("reputation.common.no_data_es"));
                    servicesResourceListValues[i]->setText(uiText("services.summary.cpu_ram_empty"));
                }
                servicesResourceNote->setText(uiText("services.resource.no_metrics"));
                return;
            }
            const auto x=ipcFields(line);
            bool totalOk=false,countOk=false,runOk=false,stopOk=false,unknownOk=false;
            bool enabledOk=false,disabledOk=false,manualOk=false,jailsCountOk=false;
            const qulonglong jailsCount=x.value("jails_count").toULongLong(&jailsCountOk);
            const QByteArray decodedJails=QByteArray::fromBase64(x.value("jails_b64").toLatin1());
            const qulonglong total=x.value("services_total").toULongLong(&totalOk);
            const qulonglong count=x.value("services_count").toULongLong(&countOk);
            const qulonglong running=x.value("services_running").toULongLong(&runOk);
            const qulonglong stopped=x.value("services_stopped").toULongLong(&stopOk);
            const qulonglong unknown=x.value("services_unknown").toULongLong(&unknownOk);
            const qulonglong enabled=x.value("services_enabled").toULongLong(&enabledOk);
            const qulonglong disabled=x.value("services_disabled").toULongLong(&disabledOk);
            const qulonglong manual=x.value("services_manual").toULongLong(&manualOk);
            const QByteArray decoded=QByteArray::fromBase64(x.value("services_b64").toLatin1());
            if(!totalOk||!countOk||!runOk||!stopOk||!unknownOk||!enabledOk||
               !disabledOk||!manualOk||!jailsCountOk||jailsCount>256||
               decodedJails.size()>8192||total>512||count!=total||
               running+stopped+unknown!=total||enabled+disabled+manual!=total||
               decoded.size()>49152) {
                servicesStatusLabel->setText(uiText("services.error.invalid_response"));
                servicesBannerText->setText(uiText("services.error.invalid_metadata"));
                servicesTable->setRowCount(0);
                servicesInventoryCount->setText(uiText("services.error.response_discarded"));
                return;
            }
            const QList<QByteArray> records=decoded.isEmpty()?QList<QByteArray>{}:decoded.split('\n');
            if(static_cast<qulonglong>(records.size())!=count) {
                servicesStatusLabel->setText(uiText("services.error.incomplete_response"));
                servicesBannerText->setText(uiText("services.error.record_count"));
                servicesTable->setRowCount(0);
                return;
            }
            const QList<QByteArray> jailRecords=decodedJails.isEmpty()?QList<QByteArray>{}:decodedJails.split('\n');
            if(static_cast<qulonglong>(jailRecords.size())!=jailsCount) {
                servicesStatusLabel->setText(uiText("services.error.jails_incomplete"));
                servicesBannerText->setText(uiText("services.error.jails_count"));
                servicesTable->setRowCount(0);
                return;
            }
            for(const QByteArray &record:jailRecords) {
                const QList<QByteArray> fields=record.split('|');
                bool jidOk=false;
                const qulonglong jid=fields.value(0).toULongLong(&jidOk);
                if(fields.size()!=3||!jidOk||jid==0||fields.at(1).isEmpty()||
                   !fields.at(2).startsWith('/')) {
                    servicesStatusLabel->setText(uiText("services.error.jails_invalid"));
                    servicesBannerText->setText(uiText("services.error.jails_malformed"));
                    servicesTable->setRowCount(0);
                    return;
                }
            }
            servicesTable->setRowCount(0);
            updateServicesActivity(records);
            updateServicesActivitySnapshot(records);
            updateJailsActivity(jailRecords);
            struct ServiceResource { QString name; double cpu; qulonglong rssKb; };
            QList<ServiceResource> serviceResources;
            for(const QByteArray &record:records) {
                const QList<QByteArray> fields=record.split('|');
                if(fields.size()!=9) {
                    servicesTable->setRowCount(0);
                    servicesStatusLabel->setText(uiText("services.error.record_invalid"));
                    servicesBannerText->setText(uiText("services.error.record_malformed"));
                    return;
                }
                bool cpuOk=false, rssOk=false;
                const double cpu=QString::fromUtf8(fields.at(7)).toDouble(&cpuOk);
                const qulonglong rssKb=QString::fromUtf8(fields.at(8)).toULongLong(&rssOk);
                if(fields.at(1)=="running" && fields.at(4)!="-" && cpuOk && rssOk &&
                   cpu>=0.0 && rssKb>0)
                    serviceResources.append({QString::fromUtf8(fields.at(0)),cpu,rssKb});
                const int row=servicesTable->rowCount();
                servicesTable->insertRow(row);
                for(int col=0;col<6;col++) {
                    QString value=QString::fromUtf8(fields.at(col==5?5:col));
                    if(col==1) {
                        if(value=="running") value=uiText("services.state.running_upper");
                        else if(value=="stopped") value=uiText("services.state.stopped_upper");
                        else value=uiText("services.state.unknown_upper");
                    } else if(col==2) {
                        if(value=="enabled") value=uiText("services.startup.enabled_upper");
                        else if(value=="disabled") value=uiText("services.startup.disabled_upper");
                        else value=uiText("services.startup.manual_upper");
                    } else if(col==3) {
                        if(value=="system") value=uiText("services.origin.system");
                        else if(value=="third_party") value=uiText("services.origin.third_party");
                        else value=uiText("services.origin.unknown");
                    }
                    auto *item=new QTableWidgetItem(value);
                    if(col==0||col==4)
                        item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    if(col==1) {
                        item->setForeground(value==uiText("services.state.running_upper")?QColor("#15803d"):
                            value==uiText("services.state.stopped_upper")?QColor("#b45309"):QColor("#64748b"));
                        item->setToolTip(QString::fromUtf8(fields.at(6)));
                    }
                    if(col==5)
                        item->setToolTip(value);
                    servicesTable->setItem(row,col,item);
                }
            }
            std::sort(serviceResources.begin(),serviceResources.end(),
                [](const ServiceResource &a,const ServiceResource &b) {
                    if(a.cpu!=b.cpu) return a.cpu>b.cpu;
                    return a.rssKb>b.rssKb;
                });
            const int resourceCount=static_cast<int>(serviceResources.size()<5?serviceResources.size():5);
            const double maxCpu=resourceCount>0?serviceResources.first().cpu:1.0;
            const int cpuScale=qMax(100,static_cast<int>(maxCpu*100.0)+1);
            auto humanMemory=[](qulonglong kb) {
                const double bytes=static_cast<double>(kb)*1024.0;
                if(bytes>=1024.0*1024.0*1024.0)
                    return QString("%1 GB").arg(bytes/(1024.0*1024.0*1024.0),0,'f',2);
                if(bytes>=1024.0*1024.0)
                    return QString("%1 MB").arg(bytes/(1024.0*1024.0),0,'f',1);
                return QString("%1 KB").arg(kb);
            };
            for(int i=0;i<5;i++) {
                if(i<resourceCount) {
                    const auto &entry=serviceResources.at(i);
                    servicesResourceChartNames[i]->setText(entry.name);
                    servicesResourceChartNames[i]->setToolTip(entry.name);
                    servicesResourceBars[i]->setRange(0,cpuScale);
                    servicesResourceBars[i]->setValue(qBound(0,qRound(entry.cpu*100.0),cpuScale));
                    servicesResourceListNames[i]->setText(entry.name);
                    servicesResourceListNames[i]->setToolTip(entry.name);
                    servicesResourceListValues[i]->setText(
                        uiText("services.resource.cpu_ram").arg(entry.cpu,0,'f',1).arg(humanMemory(entry.rssKb)));
                } else {
                    servicesResourceChartNames[i]->setText(uiText("reputation.common.no_data_es"));
                    servicesResourceBars[i]->setRange(0,100);
                    servicesResourceBars[i]->setValue(0);
                    servicesResourceListNames[i]->setText(uiText("reputation.common.no_data_es"));
                    servicesResourceListValues[i]->setText(uiText("services.summary.cpu_ram_empty"));
                }
            }
            servicesResourceNote->setText(resourceCount>0
                ?uiText("services.resource.top_cpu").arg(resourceCount)
                :uiText("services.resource.none_verified"));
            const qulonglong maximum=qMax<qulonglong>(1,total);
            servicesMetricValues[0]->setText(QString::number(total));
            servicesMetricHints[0]->setText(uiText("services.metric.rc_scripts"));
            servicesMetricValues[1]->setText(QString::number(running));
            servicesMetricHints[1]->setText(uiText("services.metric.percent_total").arg(total?running*100/total:0));
            servicesMetricValues[2]->setText(QString::number(stopped));
            servicesMetricHints[2]->setText(uiText("services.metric.percent_total").arg(total?stopped*100/total:0));
            servicesMetricValues[3]->setText(QString::number(enabled));
            servicesMetricHints[3]->setText(uiText("services.metric.percent_total").arg(total?enabled*100/total:0));
            const qulonglong stateCounts[]={running,stopped,unknown};
            const qulonglong startupCounts[]={enabled,disabled,manual};
            for(int i=0;i<3;i++) {
                servicesStateBars[i]->setRange(0,static_cast<int>(maximum));
                servicesStateBars[i]->setValue(static_cast<int>(stateCounts[i]));
                servicesStateValues[i]->setText(QString::number(stateCounts[i]));
                servicesStartupBars[i]->setRange(0,static_cast<int>(maximum));
                servicesStartupBars[i]->setValue(static_cast<int>(startupCounts[i]));
                servicesStartupValues[i]->setText(QString::number(startupCounts[i]));
            }
            servicesStatusLabel->setText(uiText("services.status.readonly"));
            servicesBannerText->setText(uiText("services.status.completed")
                .arg(QDateTime::currentDateTime().toString("HH:mm:ss")).arg(total));
            filterServicesInventory();
            servicesInventoryNote->setText(uiText("services.inventory.summary")
                .arg(running).arg(stopped).arg(unknown).arg(enabled).arg(disabled).arg(manual));
        },131072);
    }


    void navigateToPage(int pageIndex,int tabIndex=-1) {
        if(!pages || pageIndex<0 || pageIndex>=pages->count() || pageIndex>=nav.size()) return;
        for(int i=0;i<nav.size();++i) nav[i]->setChecked(i==pageIndex);
        pages->setCurrentIndex(pageIndex);
        if(pageIndex==PageNetworkFirewall && tabIndex>=0 && networkFirewallTabs)
            networkFirewallTabs->setCurrentIndex(tabIndex);
        if(pageIndex==PageSecurity && tabIndex>=0 && securityTabs)
            securityTabs->setCurrentIndex(tabIndex);
        const QString titles[]={uiText("page.home"),uiText("page.network"),uiText("page.security"),uiText("page.protection"),uiText("page.services"),uiText("page.logs"),uiText("page.settings")};
        pageTitle->setText(titles[pageIndex]);
        if(pageIndex==PageHome) refreshDashboardSummary();
        if(pageIndex==PageSecurity && securityTabs && securityTabs->currentIndex()==2) refreshIntegrityPage();
        if(pageIndex==PageNetworkFirewall && networkFirewallTabs && networkFirewallTabs->currentIndex()==5) refreshFirewallPage();
        if(pageIndex==PageServices) {
            refreshServicesPage();
            if(servicesRefreshTimer) servicesRefreshTimer->start();
        } else if(servicesRefreshTimer) {
            servicesRefreshTimer->stop();
        }
    }

    void updateLogSourceDetails(int row) {
        if(row<0 || row>=logsSources.size()) {
            logsOriginBadge->setText(uiText("logs.no_selection"));
            logsOriginBadge->setStyleSheet("background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;");
            logsSelectedName->setText(uiText("logs.select_log_file"));
            logsSelectedPath->setText(uiText("logs.full_path_placeholder"));
            logsSelectedInfo->setText(uiText("logs.catalog.description"));
            return;
        }
        const QFileInfo info=logsSources.at(row);
        const QString path=info.absoluteFilePath();
        const bool thirdParty=path.startsWith("/usr/local/var/log/");
        logsOriginBadge->setText(thirdParty?uiText("logs.origin.third_party"):uiText("logs.origin.system"));
        logsOriginBadge->setStyleSheet(thirdParty
            ?"background:#fff7ed;color:#9a3412;border:1px solid #fed7aa;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;"
            :"background:#eff6ff;color:#1d4ed8;border:1px solid #dbeafe;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;");
        logsSelectedName->setText(info.fileName());
        logsSelectedPath->setText(path);
        const QString kind=info.isDir()?uiText("logs.kind.directory"):uiText("logs.kind.file");
        const QString owner=info.owner().isEmpty()?uiText("logs.unknown"):info.owner();
        const QString group=info.group().isEmpty()?uiText("logs.unknown"):info.group();
        logsSelectedInfo->setText(uiText("logs.metadata.format")
            .arg(kind,QString::number(info.size()),owner,group,
                 info.lastModified().toString("yyyy-MM-dd HH:mm:ss"),
                 thirdParty?uiText("logs.origin.third_party_path"):uiText("logs.origin.system_path")));
    }

    void refreshLogSources() {
        if(!logsSourceList) return;
        logsSourceList->clear();
        logsSources.clear();
        const QString roots[]={"/var/log","/usr/local/var/log"};
        QStringList seen;
        for(const QString &root:roots) {
            if(!QDir(root).exists()) continue;
            QDirIterator iterator(root,
                QDir::Files|QDir::Hidden|QDir::NoDotAndDotDot|QDir::NoSymLinks,
                QDirIterator::Subdirectories);
            while(iterator.hasNext() && logsSources.size()<1000) {
                iterator.next();
                const QFileInfo info=iterator.fileInfo();
                if(!info.isFile() || info.isSymLink()) continue;
                const QString path=info.absoluteFilePath();
                if(seen.contains(path)) continue;
                seen.append(path);
                logsSources.append(info);
            }
        }
        std::sort(logsSources.begin(),logsSources.end(),[](const QFileInfo &a,const QFileInfo &b) {
            return a.absoluteFilePath().compare(b.absoluteFilePath(),Qt::CaseInsensitive)<0;
        });
        for(const QFileInfo &info:logsSources) {
            auto *item=new QListWidgetItem(info.fileName()+"\n"+info.absoluteFilePath());
            item->setToolTip(info.absoluteFilePath());
            logsSourceList->addItem(item);
        }
        logsCatalogStatus->setText(uiText("logs.catalog.count")
            .arg(logsSources.size()));
        if(logsSources.isEmpty()) updateLogSourceDetails(-1);
        else {
            logsSourceList->setCurrentRow(0);
            updateLogSourceDetails(0);
        }
    }

    QWidget *logsPage() {
        auto *page=new QWidget;
        auto *layout=new QHBoxLayout(page);
        layout->setContentsMargins(0,0,0,0);
        layout->setSpacing(12);

        auto *left=panel();
        left->setMinimumWidth(310);
        left->setMaximumWidth(390);
        auto *leftLayout=new QVBoxLayout(left);
        leftLayout->setContentsMargins(12,12,12,12);
        leftLayout->setSpacing(8);
        leftLayout->addWidget(label(uiText("logs.files.title"),"font-size:11px;font-weight:800;color:#172338;"));
        logsCatalogStatus=label(uiText("logs.searching"),"font-size:10px;color:#64748b;");
        leftLayout->addWidget(logsCatalogStatus);
        logsSourceList=new QListWidget;
        logsSourceList->setObjectName("logsSourceList");
        logsSourceList->setSelectionMode(QAbstractItemView::SingleSelection);
        logsSourceList->setAlternatingRowColors(true);
        logsSourceList->setSpacing(2);
        logsSourceList->setWordWrap(true);
        logsSourceList->setStyleSheet("QListWidget{background:#ffffff;alternate-background-color:#f8fafc;color:#536176;border:1px solid #e6ebf2;outline:0;} QListWidget::item{background:#ffffff;color:#536176;padding:8px 7px;border-bottom:1px solid #edf1f5;} QListWidget::item:alternate{background:#f8fafc;color:#536176;} QListWidget::item:selected{background:#eaf2ff;color:#1d4ed8;} QListWidget::item:selected:active{background:#eaf2ff;color:#1d4ed8;}");
        leftLayout->addWidget(logsSourceList,1);
        auto *right=panel();
        auto *rightLayout=new QVBoxLayout(right);
        rightLayout->setContentsMargins(16,14,16,14);
        rightLayout->setSpacing(10);
        auto *header=new QHBoxLayout;
        header->addWidget(label(uiText("logs.details.title"),"font-size:11px;font-weight:800;color:#172338;"));
        header->addStretch();
        logsOriginBadge=label(uiText("logs.no_selection"),"background:#f1f5f9;color:#64748b;border:1px solid #e2e8f0;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;");
        header->addWidget(logsOriginBadge);
        rightLayout->addLayout(header);
        logsSelectedName=label(uiText("logs.select_file"),"font-size:17px;font-weight:750;color:#172338;");
        rightLayout->addWidget(logsSelectedName);
        logsSelectedPath=label(uiText("logs.full_path"),"font-size:10px;color:#475569;");
        logsSelectedPath->setWordWrap(true);
        logsSelectedPath->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rightLayout->addWidget(logsSelectedPath);
        auto *separator=new QFrame;
        separator->setFrameShape(QFrame::HLine);
        separator->setStyleSheet("color:#e5eaf1;");
        rightLayout->addWidget(separator);
        logsSelectedInfo=label(uiText("logs.select_file_details"),"font-size:11px;color:#64748b;");
        logsSelectedInfo->setWordWrap(true);
        logsSelectedInfo->setAlignment(Qt::AlignTop|Qt::AlignLeft);
        rightLayout->addWidget(logsSelectedInfo);
        rightLayout->addStretch();
        auto *notice=label(uiText("logs.viewer.pending_note"),"font-size:10px;color:#64748b;background:#f8fafc;border:1px solid #edf1f5;border-radius:7px;padding:10px;");
        notice->setWordWrap(true);
        rightLayout->addWidget(notice);
        layout->addWidget(left);
        layout->addWidget(right,1);
        QObject::connect(logsSourceList,&QListWidget::currentRowChanged,this,[this](int row) {
            updateLogSourceDetails(row);
        });
        refreshLogSources();
        return page;
    }

    void refreshProtectionBrowserInventory() {
        if(!protectionBrowserTable) return;
        struct BrowserCandidate {
            const char *name;
            const char *executable;
            const char *package;
            const char *profileRoot;
            const char *kind;
        };
        static const BrowserCandidate candidates[] = {
            {"Firefox","firefox","firefox",".mozilla/firefox","firefox"},
            {"Chromium","chromium","chromium",".config/chromium","chromium"},
            {"Google Chrome","google-chrome","google-chrome",".config/google-chrome","chromium"},
            {"LibreWolf","librewolf","librewolf",".librewolf","firefox"}
        };
        protectionBrowserTable->setRowCount(0);
        if(protectionBrowserProfilesTable) protectionBrowserProfilesTable->setRowCount(0);
        if(protectionBrowserExtensionsTable) protectionBrowserExtensionsTable->setRowCount(0);
        const QString home=QDir::homePath();
        for(const auto &candidate:candidates) {
            QString executable=QStandardPaths::findExecutable(
                QString::fromLatin1(candidate.executable));
            if(executable.isEmpty()) {
                const QString binary=QString::fromLatin1(candidate.executable);
                const QStringList commonPaths={
                    QStringLiteral("/usr/local/bin/")+binary,
                    QStringLiteral("/usr/bin/")+binary,
                    QStringLiteral("/usr/local/sbin/")+binary
                };
                for(const QString &path:commonPaths) {
                    const QFileInfo info(path);
                    if(info.isFile() && info.isExecutable()) {
                        executable=info.canonicalFilePath();
                        if(executable.isEmpty()) executable=info.absoluteFilePath();
                        break;
                    }
                }
            }

            QString packageVersion;
            auto queryPackage=[&](const QString &pkgPath) {
                QProcess pkg;
                pkg.setProgram(pkgPath);
                pkg.setArguments({"query","%v",QString::fromLatin1(candidate.package)});
                pkg.setProcessChannelMode(QProcess::MergedChannels);
                pkg.start();
                if(pkg.waitForStarted(1000) && pkg.waitForFinished(2500) &&
                   pkg.exitStatus()==QProcess::NormalExit && pkg.exitCode()==0)
                    return QString::fromLocal8Bit(pkg.readAll()).trimmed();
                if(pkg.state()!=QProcess::NotRunning) {
                    pkg.kill();
                    pkg.waitForFinished(300);
                }
                return QString();
            };
            packageVersion=queryPackage(QStringLiteral("/usr/sbin/pkg"));
            if(packageVersion.isEmpty())
                packageVersion=queryPackage(QStringLiteral("/usr/local/sbin/pkg"));
            if(executable.isEmpty() && packageVersion.isEmpty()) continue;

            const QString profileRoot=home+"/"+QString::fromLatin1(candidate.profileRoot);
            QList<QPair<QString,QString>> profiles;
            const QString kind=QString::fromLatin1(candidate.kind);
            if(kind=="firefox") {
                const QString iniPath=profileRoot+"/profiles.ini";
                if(QFileInfo::exists(iniPath)) {
                    QSettings ini(iniPath,QSettings::IniFormat);
                    const QStringList groups=ini.childGroups();
                    for(const QString &group:groups) {
                        if(!group.startsWith("Profile",Qt::CaseInsensitive)) continue;
                        ini.beginGroup(group);
                        const QString path=ini.value("Path").toString().trimmed();
                        const bool relative=ini.value("IsRelative",1).toInt()!=0;
                        const QString name=ini.value("Name",group).toString().trimmed();
                        ini.endGroup();
                        if(path.isEmpty()) continue;
                        const QString absolute=relative?QDir(profileRoot).filePath(path):path;
                        if(QFileInfo(absolute).isDir())
                            profiles.append(qMakePair(name.isEmpty()?group:name,
                                QDir::cleanPath(absolute)));
                    }
                }
            } else {
                const QString statePath=profileRoot+"/Local State";
                QFile stateFile(statePath);
                if(stateFile.open(QIODevice::ReadOnly)) {
                    QJsonParseError parseError;
                    const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                    if(parseError.error==QJsonParseError::NoError && doc.isObject()) {
                        const QJsonObject profileInfo=doc.object().value("profile").toObject()
                            .value("info_cache").toObject();
                        for(auto it=profileInfo.begin();it!=profileInfo.end();++it) {
                            const QString profilePath=QDir(profileRoot).filePath(it.key());
                            if(!QFileInfo(profilePath).isDir()) continue;
                            const QString name=it.value().toObject().value("name").toString(it.key());
                            profiles.append(qMakePair(name,QDir::cleanPath(profilePath)));
                        }
                    }
                }
            }

            QString version=packageVersion.isEmpty()?uiText("common.unknown"):
                packageVersion.left(160);
            if(!executable.isEmpty()) {
                QProcess process;
                process.setProgram(executable);
                process.setArguments({"--version"});
                process.setProcessChannelMode(QProcess::MergedChannels);
                process.start();
                if(process.waitForStarted(1000) && process.waitForFinished(1800)) {
                    const QString output=QString::fromLocal8Bit(process.readAll()).trimmed();
                    if(!output.isEmpty()) version=output.left(160);
                } else {
                    process.kill();
                    process.waitForFinished(300);
                }
            }
            const int row=protectionBrowserTable->rowCount();
            protectionBrowserTable->insertRow(row);
            const QStringList values={
                QString::fromLatin1(candidate.name),version,
                uiText("protection.value.third_party"),QString::number(profiles.size()),
                uiText("protection.state.detected")
            };
            for(int col=0;col<values.size();++col) {
                auto *item=new QTableWidgetItem(values.at(col));
                if(col==2) {
                    const QString detail=executable.isEmpty()
                        ? QStringLiteral("pkg: ")+QString::fromLatin1(candidate.package)
                        : executable;
                    item->setToolTip(detail);
                }
                protectionBrowserTable->setItem(row,col,item);
            }
            if(protectionBrowserProfilesTable) {
                for(const auto &profile:profiles) {
                    const int profileRow=protectionBrowserProfilesTable->rowCount();
                    protectionBrowserProfilesTable->insertRow(profileRow);
                    const QStringList profileValues={
                        QString::fromLatin1(candidate.name),profile.first,profile.second,
                        uiText("protection.state.detected")
                    };
                    for(int col=0;col<profileValues.size();++col)
                        protectionBrowserProfilesTable->setItem(profileRow,col,
                            new QTableWidgetItem(profileValues.at(col)));
                }
            }
            if(protectionBrowserExtensionsTable) {
                auto addExtension=[&](const QString &name,const QString &version,
                                      const QString &permissions,const QString &profileName,
                                      const QString &extensionId,const QString &path,bool broad) {
                    const int r=protectionBrowserExtensionsTable->rowCount();
                    protectionBrowserExtensionsTable->insertRow(r);
                    const QStringList values={
                        name.isEmpty()?extensionId:name,
                        QString::fromLatin1(candidate.name),
                        QString::number(permissions.isEmpty()?0:permissions.split(", ",Qt::SkipEmptyParts).size()),
                        profileName,
                        uiText(broad?"protection.state.review":"protection.state.information")
                    };
                    for(int c=0;c<values.size();++c) {
                        auto *item=new QTableWidgetItem(values.at(c));
                        if(c==0) {
                            item->setData(Qt::UserRole,QStringList{
                                name.isEmpty()?extensionId:name,
                                QString::fromLatin1(candidate.name),
                                version,
                                extensionId,
                                profileName,
                                path,
                                permissions.isEmpty()?uiText("common.unknown"):permissions,
                                uiText(broad?"protection.state.review":"protection.state.information")
                            });
                            item->setToolTip(uiText("protection.col.name")+QStringLiteral(": ")+values.at(0)+
                                QStringLiteral("\n")+uiText("common.refresh"));
                        }
                        protectionBrowserExtensionsTable->setItem(r,c,item);
                    }
                };
                for(const auto &profile:profiles) {
                    if(kind=="chromium") {
                        QDir root(profile.second+"/Extensions");
                        const QStringList ids=root.entryList(QDir::Dirs|QDir::NoDotAndDotDot);
                        for(const QString &id:ids) {
                            QDir idDir(root.filePath(id));
                            const QStringList versions=idDir.entryList(QDir::Dirs|QDir::NoDotAndDotDot,QDir::Name|QDir::Reversed);
                            if(versions.isEmpty()) continue;
                            const QString path=idDir.filePath(versions.first());
                            QFile file(path+"/manifest.json");
                            if(!file.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError error;
                            const QJsonDocument doc=QJsonDocument::fromJson(file.readAll(),&error);
                            if(error.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject manifest=doc.object();
                            QStringList perms;
                            for(const QJsonValue &v:manifest.value("permissions").toArray())
                                if(v.isString()) perms.append(v.toString());
                            for(const QJsonValue &v:manifest.value("host_permissions").toArray())
                                if(v.isString()) perms.append(v.toString());
                            perms.removeDuplicates();
                            bool broad=false;
                            for(const QString &p:perms)
                                if(p=="<all_urls>" || p=="http://*/*" || p=="https://*/*" ||
                                   p=="debugger" || p=="nativeMessaging" || p=="proxy" ||
                                   p=="webRequestBlocking" || p=="management") broad=true;
                            addExtension(manifest.value("name").toString(),
                                manifest.value("version").toString(),perms.join(", "),
                                profile.first,id,path,broad);
                        }
                    } else {
                        QFile file(profile.second+"/extensions.json");
                        if(!file.open(QIODevice::ReadOnly)) continue;
                        QJsonParseError error;
                        const QJsonDocument doc=QJsonDocument::fromJson(file.readAll(),&error);
                        if(error.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                        const QJsonArray addons=doc.object().value("addons").toArray();
                        for(const QJsonValue &value:addons) {
                            const QJsonObject addon=value.toObject();
                            if(addon.value("type").toString()!="extension" ||
                               !addon.value("active").toBool()) continue;
                            const QJsonObject user=addon.value("userPermissions").toObject();
                            QStringList perms;
                            for(const QJsonValue &v:user.value("permissions").toArray())
                                if(v.isString()) perms.append(v.toString());
                            for(const QJsonValue &v:user.value("origins").toArray())
                                if(v.isString()) perms.append(v.toString());
                            perms.removeDuplicates();
                            bool broad=false;
                            for(const QString &p:perms)
                                if(p=="<all_urls>" || p=="http://*/*" || p=="https://*/*" ||
                                   p=="nativeMessaging" || p=="webRequestFilterResponse") broad=true;
                            addExtension(addon.value("name").toString(),
                                addon.value("version").toString(),perms.join(", "),
                                profile.first,addon.value("id").toString(),
                                addon.value("path").toString(),broad);
                        }
                    }
                }
            }
        }
        if(protectionBrowserTable->rowCount()==0) {
            protectionBrowserTable->setRowCount(1);
            auto *item=new QTableWidgetItem(uiText("home.no_data"));
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
            protectionBrowserTable->setItem(0,0,item);
            protectionBrowserTable->setSpan(0,0,1,5);
        }
        if(protectionBrowserExtensionsTable && protectionBrowserExtensionsTable->rowCount()==0) {
            protectionBrowserExtensionsTable->setRowCount(1);
            auto *item=new QTableWidgetItem(uiText("home.no_data"));
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
            protectionBrowserExtensionsTable->setItem(0,0,item);
            protectionBrowserExtensionsTable->setSpan(0,0,1,5);
        }
        if(protectionBrowserProfilesTable && protectionBrowserProfilesTable->rowCount()==0) {
            protectionBrowserProfilesTable->setRowCount(1);
            auto *item=new QTableWidgetItem(uiText("home.no_data"));
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
            protectionBrowserProfilesTable->setItem(0,0,item);
            protectionBrowserProfilesTable->setSpan(0,0,1,4);
        }
        protectionBrowserTable->resizeRowsToContents();
        if(protectionBrowserProfilesTable) protectionBrowserProfilesTable->resizeRowsToContents();
        if(protectionBrowserExtensionsTable) protectionBrowserExtensionsTable->resizeRowsToContents();
    }

    QWidget *protectionPage() {
        auto *page=new QWidget;
        auto *root=new QVBoxLayout(page);
        root->setContentsMargins(0,0,0,0);
        root->setSpacing(8);

        auto *tabs=new QTabWidget(page);
        tabs->setDocumentMode(true);
        tabs->setAutoFillBackground(true);
        tabs->setStyleSheet(R"(
            QTabWidget { background:#f4f6fa; }
            QTabWidget::pane { background:#f4f6fa; border:0; top:-1px; }
            QTabBar { background:#f4f6fa; }
            QTabBar::tab-bar { background:#f4f6fa; }
            QTabBar::tab {
                background:#e9eef5; color:#536176;
                border:1px solid #dfe6ef; border-bottom:0;
                border-top-left-radius:7px; border-top-right-radius:7px;
                padding:8px 18px; margin-right:4px;
                font-size:11px; font-weight:650;
            }
            QTabBar::tab:selected {
                background:#ffffff; color:#1d4ed8; border-color:#dfe6ef;
            }
            QTabBar::tab:hover:!selected { background:#f8fafc; }
        )");
        protectionTabs=tabs;

        auto makeCard=[](const QString &heading,const QString &value,const QString &hint,
                         const QString &accent) {
            auto *card=panel();
            auto *box=new QVBoxLayout(card);
            box->setContentsMargins(14,11,14,11);
            box->setSpacing(4);
            box->addWidget(label(heading,
                "font-size:9px;font-weight:800;letter-spacing:0.4px;color:#64748b;"));
            auto *v=label(value,QString("font-size:22px;font-weight:800;color:%1;").arg(accent));
            box->addWidget(v);
            auto *h=label(hint,"font-size:10px;color:#8491a5;");
            h->setWordWrap(true);
            box->addWidget(h);
            card->setMinimumHeight(88);
            return card;
        };
        auto makeTable=[](const QStringList &headers,const QList<QStringList> &rows) {
            auto *table=new QTableWidget(static_cast<int>(rows.size()),headers.size());
            table->setHorizontalHeaderLabels(headers);
            table->verticalHeader()->setVisible(false);
            table->setEditTriggers(QAbstractItemView::NoEditTriggers);
            table->setSelectionBehavior(QAbstractItemView::SelectRows);
            table->setSelectionMode(QAbstractItemView::SingleSelection);
            table->setAlternatingRowColors(true);
            table->setShowGrid(false);
            table->setMinimumHeight(190);
            table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
            for(int r=0;r<rows.size();++r) {
                for(int c=0;c<headers.size();++c) {
                    auto *item=new QTableWidgetItem(rows.at(r).value(c));
                    if(c==0) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                    table->setItem(r,c,item);
                }
            }
            return table;
        };
        auto makeTab=[](const QString &heading,const QString &description) {
            auto *tab=new QWidget;
            auto *layout=new QVBoxLayout(tab);
            layout->setContentsMargins(0,8,0,0);
            layout->setSpacing(10);
            auto *intro=panel();
            auto *introLayout=new QVBoxLayout(intro);
            introLayout->setContentsMargins(14,11,14,11);
            introLayout->setSpacing(3);
            introLayout->addWidget(label(heading,"font-size:14px;font-weight:800;color:#172338;"));
            auto *desc=label(description,"font-size:10px;color:#64748b;");
            desc->setWordWrap(true);
            introLayout->addWidget(desc);
            layout->addWidget(intro);
            return std::pair<QWidget*,QVBoxLayout*>(tab,layout);
        };
        auto addNote=[](QVBoxLayout *layout,const QString &text) {
            auto *note=panel();
            auto *box=new QVBoxLayout(note);
            box->setContentsMargins(12,9,12,9);
            auto *body=label(text,"font-size:10px;color:#64748b;");
            body->setWordWrap(true);
            box->addWidget(body);
            layout->addWidget(note);
        };

        // RESUMEN
        {
            auto tab=makeTab(uiText("protection.summary.title"),
                uiText("protection.summary.description"));
            auto *layout=tab.second;
            auto *metrics=new QGridLayout;
            metrics->setSpacing(9);
            metrics->addWidget(makeCard(uiText("protection.metric.browsers"),"3",uiText("protection.metric.review_pending_2"),"#2563eb"),0,0);
            metrics->addWidget(makeCard(uiText("protection.metric.extensions"),"12",uiText("protection.metric.review_required_2"),"#7c3aed"),0,1);
            metrics->addWidget(makeCard(uiText("protection.metric.risk_items"),"4",uiText("protection.metric.high2_medium2"),"#dc2626"),0,2);
            metrics->addWidget(makeCard(uiText("protection.metric.recoverable_space"),"1.8 GB",uiText("protection.metric.simulated_cache"),"#0f766e"),0,3);
            layout->addLayout(metrics);
            auto *grid=new QGridLayout;
            grid->setSpacing(9);
            auto moduleCard=[&](const QString &name,const QString &state,const QString &detail,
                                const QString &color) {
                auto *card=panel();
                auto *box=new QVBoxLayout(card);
                box->setContentsMargins(14,12,14,12);
                box->setSpacing(6);
                auto *head=new QHBoxLayout;
                head->addWidget(label(name,"font-size:12px;font-weight:800;color:#172338;"));
                head->addStretch();
                head->addWidget(label(state,QString("background:%1;color:#ffffff;border-radius:5px;padding:4px 7px;font-size:9px;font-weight:800;").arg(color)));
                box->addLayout(head);
                auto *text=label(detail,"font-size:10px;color:#64748b;");
                text->setWordWrap(true);
                box->addWidget(text);
                return card;
            };
            grid->addWidget(moduleCard(uiText("protection.module.browsers"),uiText("protection.state.review"),
                uiText("protection.module.browser_detail"),"#b45309"),0,0);
            grid->addWidget(moduleCard(uiText("protection.module.antivirus"),uiText("protection.state.demo"),
                uiText("protection.module.antivirus_detail"),"#64748b"),0,1);
            grid->addWidget(moduleCard(uiText("protection.module.cleanup"),uiText("protection.state.pending"),
                uiText("protection.module.cleanup_detail"),"#64748b"),1,0);
            grid->addWidget(moduleCard(uiText("protection.module.privacy"),uiText("protection.state.review"),
                uiText("protection.module.privacy_detail"),"#b45309"),1,1);
            layout->addLayout(grid);
            auto *activity=panel();
            auto *activityLayout=new QVBoxLayout(activity);
            activityLayout->setContentsMargins(12,10,12,10);
            activityLayout->setSpacing(7);
            activityLayout->addWidget(label(uiText("protection.events.recent_demo"),
                "font-size:10px;font-weight:800;color:#334155;"));
            activityLayout->addWidget(makeTable(
                {uiText("protection.col.time"),uiText("protection.col.module"),uiText("protection.col.event"),uiText("security.integrity.col.result")},
                {{"14:32",uiText("protection.module.browsers"),uiText("protection.event.extension_permissions"),uiText("protection.state.review")},
                 {"14:18",uiText("protection.module.privacy"),uiText("protection.event.site_notifications"),uiText("protection.state.information")},
                 {"13:55",uiText("protection.module.cleanup"),uiText("protection.event.cache_found"),uiText("protection.state.pending")}}));
            layout->addWidget(activity,1);
            addNote(layout,uiText("protection.summary.disclaimer"));
            tabs->addTab(tab.first,tabIcon(QStyle::SP_DialogApplyButton,QColor("#2563eb")),uiText("protection.tab.summary"));
        }

        // NAVEGADORES
        {
            auto tab=makeTab(uiText("protection.browsers.title"),
                uiText("protection.browsers.description"));
            auto *layout=tab.second;
            auto *browsers=panel();
            auto *bv=new QVBoxLayout(browsers);
            bv->setContentsMargins(12,10,12,10);
            bv->setSpacing(7);
            auto *heading=new QHBoxLayout;
            heading->addWidget(label(uiText("protection.browsers.title"),
                "font-size:10px;font-weight:800;color:#334155;"),1);
            auto *refresh=new QPushButton(uiText("common.refresh"));
            refresh->setCursor(Qt::PointingHandCursor);
            heading->addWidget(refresh);
            bv->addLayout(heading);
            protectionBrowserTable=makeTable(
                {uiText("protection.col.browser"),uiText("protection.col.version"),
                 uiText("protection.col.origin"),uiText("protection.browsers.profiles"),
                 uiText("protection.col.assessment")},{});
            bv->addWidget(protectionBrowserTable,1);
            layout->addWidget(browsers,1);
            QObject::connect(refresh,&QPushButton::clicked,this,
                [this]{refreshProtectionBrowserInventory();});
            auto *profilesPanel=panel();
            auto *profilesLayout=new QVBoxLayout(profilesPanel);
            profilesLayout->setContentsMargins(12,10,12,10);
            profilesLayout->setSpacing(7);
            profilesLayout->addWidget(label(uiText("protection.browsers.profiles"),
                "font-size:10px;font-weight:800;color:#334155;"));
            protectionBrowserProfilesTable=makeTable(
                {uiText("protection.col.browser"),uiText("protection.col.name"),
                 uiText("protection.col.origin"),uiText("protection.col.assessment")},{});
            profilesLayout->addWidget(protectionBrowserProfilesTable,1);
            layout->addWidget(profilesPanel,1);
            auto *extensions=panel();
            auto *ev=new QVBoxLayout(extensions);
            ev->setContentsMargins(12,10,12,10);
            ev->setSpacing(7);
            ev->addWidget(label(uiText("protection.metric.extensions"),
                "font-size:10px;font-weight:800;color:#334155;"));
            protectionBrowserExtensionsTable=makeTable(
                {uiText("protection.col.name"),uiText("protection.col.browser"),
                 uiText("protection.col.permissions"),uiText("protection.col.origin"),
                 uiText("protection.col.risk")},{});
            protectionBrowserExtensionsTable->setColumnHidden(3,true);
            protectionBrowserExtensionsTable->horizontalHeader()->setSectionResizeMode(0,QHeaderView::Stretch);
            protectionBrowserExtensionsTable->horizontalHeader()->setSectionResizeMode(1,QHeaderView::ResizeToContents);
            protectionBrowserExtensionsTable->horizontalHeader()->setSectionResizeMode(2,QHeaderView::ResizeToContents);
            protectionBrowserExtensionsTable->horizontalHeader()->setSectionResizeMode(4,QHeaderView::ResizeToContents);
            protectionBrowserExtensionsTable->setWordWrap(false);
            QObject::connect(protectionBrowserExtensionsTable,&QTableWidget::cellDoubleClicked,
                this,[this](int row,int column) {
                    Q_UNUSED(column);
                    if(!protectionBrowserExtensionsTable) return;
                    auto *item=protectionBrowserExtensionsTable->item(row,0);
                    if(!item) return;
                    const QStringList detail=item->data(Qt::UserRole).toStringList();
                    if(detail.size()<8) return;
                    QDialog dialog(this);
                    dialog.setWindowTitle(detail.at(0));
                    dialog.resize(640,460);
                    auto *layout=new QVBoxLayout(&dialog);
                    auto *form=new QFormLayout;
                    auto makeValue=[](const QString &value) {
                        auto *field=new QLabel(value.isEmpty()?uiText("common.unknown"):value);
                        field->setWordWrap(true);
                        field->setTextInteractionFlags(Qt::TextSelectableByMouse);
                        field->setAlignment(Qt::AlignLeft|Qt::AlignTop);
                        return field;
                    };
                    form->addRow(uiText("protection.col.browser"),makeValue(detail.at(1)));
                    form->addRow("Version",makeValue(detail.at(2)));
                    form->addRow("ID",makeValue(detail.at(3)));
                    form->addRow(uiText("protection.browsers.profiles"),makeValue(detail.at(4)));
                    form->addRow("Path",makeValue(detail.at(5)));
                    form->addRow(uiText("protection.col.permissions"),makeValue(detail.at(6)));
                    form->addRow(uiText("protection.col.risk"),makeValue(detail.at(7)));
                    layout->addLayout(form,1);
                    auto *buttons=new QDialogButtonBox(QDialogButtonBox::Close);
                    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
                    layout->addWidget(buttons);
                    dialog.exec();
                });
            ev->addWidget(protectionBrowserExtensionsTable,1);
            layout->addWidget(extensions,1);
            addNote(layout,uiText("protection.browsers.privacy_note"));
            tabs->addTab(tab.first,tabIcon(QStyle::SP_BrowserReload,QColor("#7c3aed")),
                uiText("protection.module.browsers"));
            refreshProtectionBrowserInventory();
        }

        // ANTIVIRUS
        {
            auto tab=makeTab(uiText("protection.antivirus.title"),
                uiText("protection.antivirus.description"));
            auto *layout=tab.second;
            auto *metrics=new QGridLayout;
            metrics->setSpacing(9);
            metrics->addWidget(makeCard(uiText("protection.antivirus.engine"),"DEMO AV 1.0",uiText("protection.antivirus.not_installed"),"#64748b"),0,0);
            metrics->addWidget(makeCard(uiText("protection.antivirus.protection"),uiText("protection.state.simulated"),uiText("protection.antivirus.no_realtime"),"#64748b"),0,1);
            metrics->addWidget(makeCard(uiText("protection.antivirus.last_scan"),"14:20",uiText("protection.antivirus.fake_run"),"#2563eb"),0,2);
            metrics->addWidget(makeCard(uiText("protection.antivirus.detections"),"2",uiText("protection.antivirus.demo_samples"),"#dc2626"),0,3);
            layout->addLayout(metrics);
            auto *results=panel();
            auto *rv=new QVBoxLayout(results);
            rv->setContentsMargins(12,10,12,10);
            rv->setSpacing(7);
            rv->addWidget(label(uiText("protection.antivirus.results_demo"),
                "font-size:10px;font-weight:800;color:#334155;"));
            rv->addWidget(makeTable({uiText("protection.col.object"),uiText("security.integrity.col.result"),uiText("protection.col.severity"),uiText("protection.col.status")},
                {{"sample-eicar.com",uiText("protection.state.detected_demo"),uiText("protection.severity.high"),uiText("protection.state.simulated")},
                 {"test-archive.zip",uiText("protection.state.quarantined_demo"),uiText("protection.severity.medium"),uiText("protection.state.simulated")},
                 {"system-file.txt",uiText("protection.state.no_threats_demo"),"—",uiText("protection.state.simulated")}}));
            layout->addWidget(results,1);
            addNote(layout,uiText("protection.antivirus.disclaimer"));
            tabs->addTab(tab.first,tabIcon(QStyle::SP_MessageBoxWarning,QColor("#dc2626")),uiText("protection.tab.antivirus"));
        }

        // LIMPIEZA
        {
            auto tab=makeTab(uiText("protection.cleanup.title"),
                uiText("protection.cleanup.description"));
            auto *layout=tab.second;
            const bool spanish=gUiLanguage.startsWith("es");
            auto tr=[spanish](const QString &es,const QString &en){return spanish?es:en;};

            struct CleanupTask { QString id; QString es; QString en; };
            struct CleanupCategory { QString id; QString es; QString en; QString detailEs; QString detailEn; QList<CleanupTask> tasks; };
            struct CleanupUiState {
                QString currentMode="automatic";
                QHash<QString,QPushButton*> modeControls;
                QHash<QString,QCheckBox*> taskChecks;
                QHash<QString,QSet<QString>> modeSelections;
                QLabel *modeDescription=nullptr;
                QLabel *selectionLabel=nullptr;
                std::function<void()> updateSelection;
            };
            auto state=std::make_shared<CleanupUiState>();

            auto *modePanel=panel();
            auto *modeLayout=new QVBoxLayout(modePanel);
            modeLayout->setContentsMargins(12,10,12,10);
            modeLayout->setSpacing(8);
            modeLayout->addWidget(label(tr("NIVEL DE LIMPIEZA","CLEANUP LEVEL"),
                "font-size:10px;font-weight:800;color:#334155;"));
            auto *modeButtons=new QHBoxLayout;
            modeButtons->setSpacing(7);
            const QStringList modeIds={"automatic","conservative","balanced","advanced"};
            const QStringList modeNames={
                tr("Automático","Automatic"),tr("Conservador","Conservative"),
                tr("Equilibrado","Balanced"),tr("Avanzado","Advanced")};
            for(int i=0;i<modeIds.size();++i) {
                auto *button=new QPushButton(modeNames.at(i));
                button->setCheckable(true);
                button->setCursor(Qt::PointingHandCursor);
                button->setMinimumHeight(34);
                state->modeControls.insert(modeIds.at(i),button);
                modeButtons->addWidget(button,1);
            }
            state->modeControls.value(state->currentMode)->setChecked(true);
            modeLayout->addLayout(modeButtons);
            auto *modeDescription=label(
                tr("Solo se seleccionan temporales seguros y cachés regenerables. Las demás tareas quedan desactivadas.",
                   "Only safe temporary files and regenerable caches are selected. All other tasks remain disabled."),
                "font-size:10px;color:#64748b;");
            modeDescription->setWordWrap(true);
            state->modeDescription=modeDescription;
            modeLayout->addWidget(modeDescription);
            layout->addWidget(modePanel);

            QList<CleanupCategory> categories={
                {"packages","Paquetes y Ports","Packages and Ports","Cachés, dependencias y residuos de compilación","Caches, dependencies and build leftovers",{
                    {"pkg_stale_cache","Caché obsoleta de paquetes","Outdated package cache"},
                    {"pkg_full_cache","Caché completa de paquetes","Entire package cache"},
                    {"pkg_orphans","Dependencias huérfanas de pkg","Orphaned pkg dependencies"},
                    {"pkg_old_installed","Paquetes instalados antiguos","Old installed packages"},
                    {"ports_work","Directorios de trabajo de Ports","Ports work directories"},
                    {"ports_distfiles","Archivos distfiles antiguos","Old Ports distfiles"},
                    {"pkg_repo_metadata","Metadatos de repositorios","Repository metadata cache"},
                    {"pkg_duplicate_archives","Archivos de paquetes duplicados","Duplicate package archives"}}},
                {"logs","Logs y registros","Logs and records","Registros históricos y rotados","Historical and rotated logs",{
                    {"logs_active","Logs activos de gran tamaño","Oversized active logs"},
                    {"logs_rotated_plain","Logs rotados sin comprimir","Rotated uncompressed logs"},
                    {"logs_compressed","Logs comprimidos antiguos","Old compressed logs"},
                    {"logs_app_history","Logs históricos de aplicaciones","Historical application logs"},
                    {"logs_removed_services","Logs de servicios desinstalados","Logs from uninstalled services"},
                    {"logs_periodic","Informes antiguos de periodic","Old periodic reports"},
                    {"logs_pkg","Registros de instalación de paquetes","Package installation records"},
                    {"logs_desktop","Logs de aplicaciones de escritorio","Desktop application logs"},
                    {"logs_security","Logs de seguridad, autenticación, auditoría y PF","Security, authentication, audit and PF logs"}}},
                {"temporary","Temporales y cachés","Temporary files and caches","Archivos temporales del sistema y datos regenerables","System temporary files and regenerable data",{
                    {"tmp_files","Archivos regulares antiguos de /tmp","Old regular files in /tmp"},
                    {"tmp_empty_dirs","Directorios vacíos antiguos de /tmp","Old empty directories in /tmp"},
                    {"var_tmp","Archivos de /var/tmp","Files in /var/tmp"},
                    {"app_temp","Temporales de aplicaciones","Application temporary files"},
                    {"session_temp","Temporales de sesiones","Session temporary files"},
                    {"thumbnails","Caché de miniaturas regenerables","Regenerable thumbnail cache"},
                    {"icons_fonts","Caché de iconos y fuentes","Icon and font cache"},
                    {"build_cache","Cachés de compilación","Build caches"},
                    {"app_cache","Cachés generales de aplicaciones","General application caches"},
                    {"update_temp","Temporales de actualizaciones completadas","Completed update temporary files"},
                    {"recovery_files","Archivos de recuperación de aplicaciones","Application recovery files"}}},
                {"browsers","Navegadores","Browsers","Cachés por navegador y perfil","Caches by browser and profile",{
                    {"browser_http","Caché HTTP","HTTP cache"},
                    {"browser_images","Caché de imágenes","Image cache"},
                    {"browser_media","Caché multimedia","Media cache"},
                    {"browser_gpu","Caché GPU","GPU cache"},
                    {"browser_code","Caché de código","Code cache"},
                    {"browser_service_worker","Caché Service Worker","Service Worker cache"},
                    {"browser_partial_downloads","Descargas parciales abandonadas","Abandoned partial downloads"},
                    {"browser_cookies","Cookies","Cookies"},
                    {"browser_sessions","Sesiones","Sessions"},
                    {"browser_profile_data","Historial, contraseñas, marcadores, extensiones y perfiles","History, passwords, bookmarks, extensions and profiles"}}},
                {"backups","Backups y snapshots","Backups and snapshots","Copias locales, ZFS y recuperación","Local backups, ZFS and recovery",{
                    {"zfs_old_snapshots","Snapshots ZFS antiguos","Old ZFS snapshots"},
                    {"zfs_repeated_snapshots","Snapshots repetidos","Repeated snapshots"},
                    {"backup_local_old","Backups locales antiguos","Old local backups"},
                    {"backup_incomplete","Backups incompletos","Incomplete backups"},
                    {"backup_removed_apps","Backups de aplicaciones desinstaladas","Backups of uninstalled applications"},
                    {"old_iso","Imágenes ISO antiguas","Old ISO images"},
                    {"boot_environments","Boot Environments antiguos","Old Boot Environments"},
                    {"install_images","Imágenes de instalación antiguas","Old installation images"}}},
                {"duplicates","Duplicados y archivos huérfanos","Duplicates and orphaned files","Archivos repetidos, antiguos o sin propietario válido","Duplicate, old or ownerless files",{
                    {"duplicate_sha","Archivos duplicados por SHA-256","SHA-256 duplicate files"},
                    {"duplicate_downloads","Descargas duplicadas","Duplicate downloads"},
                    {"large_old_files","Archivos grandes sin uso reciente","Large files without recent use"},
                    {"invalid_owner","Archivos con UID/GID inexistente","Files with invalid UID/GID"},
                    {"abandoned_dirs","Directorios temporales abandonados","Abandoned temporary directories"},
                    {"old_installers","Instaladores antiguos","Old installers"},
                    {"package_extracts","Archivos extraídos de paquetes","Extracted package archives"},
                    {"old_reports","Informes y exportaciones antiguos","Old reports and exports"},
                    {"vm_images","Imágenes de máquinas virtuales antiguas","Old virtual-machine images"},
                    {"unreferenced_files","Archivos sin referencias conocidas","Files without known references"}}},
                {"diagnostics","Diagnósticos y volcados","Diagnostics and dumps","Informes de fallos y datos de recuperación","Crash reports and recovery data",{
                    {"core_dumps","Core dumps de aplicaciones","Application core dumps"},
                    {"kernel_dumps","Volcados del kernel en /var/crash","Kernel dumps in /var/crash"},
                    {"crash_reports","Informes de fallos","Crash reports"},
                    {"service_diagnostics","Diagnósticos de servicios","Service diagnostics"},
                    {"failed_update_logs","Registros de actualizaciones fallidas","Failed update logs"},
                    {"debug_temp","Temporales de depuración","Debug temporary files"},
                    {"database_dumps","Volcados de bases de datos","Database dumps"},
                    {"vm_diagnostics","Diagnósticos de máquinas virtuales","Virtual machine diagnostics"}}}
            };

            QSet<QString> automatic;
            automatic.insert("tmp_files");
            automatic.insert("tmp_empty_dirs");
            automatic.insert("thumbnails");
            state->modeSelections.insert("automatic",automatic);
            QSet<QString> conservative=automatic;
            conservative.insert("pkg_stale_cache");
            conservative.insert("browser_http");
            conservative.insert("browser_images");
            conservative.insert("browser_gpu");
            state->modeSelections.insert("conservative",conservative);
            QSet<QString> balanced=conservative;
            for(const QString &id:QStringList{"pkg_orphans","ports_work","ports_distfiles","logs_rotated_plain","logs_compressed","logs_app_history","logs_periodic","app_temp","var_tmp","browser_media","browser_code","browser_service_worker","browser_partial_downloads","old_installers","package_extracts"})
                balanced.insert(id);
            state->modeSelections.insert("balanced",balanced);
            QSet<QString> advanced;
            for(const auto &category:categories)
                for(const auto &task:category.tasks) advanced.insert(task.id);
            state->modeSelections.insert("advanced",advanced);

            auto *categoryScroll=new QScrollArea;
            categoryScroll->setWidgetResizable(true);
            categoryScroll->setFrameShape(QFrame::NoFrame);
            categoryScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
            categoryScroll->setMinimumHeight(190);
            auto *categoryContent=new ResponsiveCleanupGrid;
            for(const auto &category:categories) {
                auto *card=panel();
                auto *cardLayout=new QVBoxLayout(card);
                cardLayout->setContentsMargins(10,8,10,8);
                cardLayout->setSpacing(6);
                auto *header=new QPushButton(QString("%1  ·  %2 %3")
                    .arg(spanish?category.es:category.en).arg(category.tasks.size()).arg(tr("tareas","tasks")));
                header->setCheckable(true);
                header->setChecked(category.id=="temporary");
                header->setCursor(Qt::PointingHandCursor);
                header->setMinimumHeight(32);
                header->setStyleSheet("text-align:left;font-weight:800;padding:6px 8px;");
                cardLayout->addWidget(header);
                auto *detail=label(spanish?category.detailEs:category.detailEn,
                    "font-size:10px;color:#64748b;");
                detail->setWordWrap(true);
                cardLayout->addWidget(detail);
                auto *body=new QWidget;
                auto *bodyLayout=new QVBoxLayout(body);
                bodyLayout->setContentsMargins(8,3,8,4);
                bodyLayout->setSpacing(4);
                for(const auto &task:category.tasks) {
                    auto *check=new QCheckBox(spanish?task.es:task.en);
                    check->setChecked(state->modeSelections.value(state->currentMode).contains(task.id));
                    check->setProperty("cleanupTaskId",task.id);
                    state->taskChecks.insert(task.id,check);
                    bodyLayout->addWidget(check);
                }
                body->setVisible(category.id=="temporary");
                detail->setVisible(category.id!="temporary");
                QObject::connect(header,&QPushButton::toggled,body,&QWidget::setVisible);
                QObject::connect(header,&QPushButton::toggled,detail,&QWidget::setHidden);
                cardLayout->addWidget(body);
                static_cast<ResponsiveCleanupGrid*>(categoryContent)->addCard(card);
            }
            categoryScroll->setWidget(categoryContent);
            layout->addWidget(categoryScroll,1);

            auto *summary=panel();
            auto *summaryLayout=new QVBoxLayout(summary);
            summaryLayout->setContentsMargins(12,9,12,9);
            summaryLayout->setSpacing(5);
            auto *selectionLabel=label("", "font-size:11px;font-weight:800;color:#334155;");
            auto *safetyLabel=label(
                tr("Los elementos en uso, con dependencias o de riesgo se omitirán o requerirán revisión. Cambiar de nivel solo modifica la selección; nunca elimina archivos.",
                   "In-use, dependent or risky items will be skipped or require review. Changing the level only changes selections; it never deletes files."),
                "font-size:10px;color:#64748b;");
            safetyLabel->setWordWrap(true);
            summaryLayout->addWidget(selectionLabel);
            summaryLayout->addWidget(safetyLabel);
            layout->addWidget(summary);

            state->selectionLabel=selectionLabel;
            std::weak_ptr<CleanupUiState> weakState=state;
            state->updateSelection=[weakState,tr](){
                auto locked=weakState.lock();
                if(!locked) return;
                int selected=0,total=0;
                for(auto it=locked->taskChecks.begin();it!=locked->taskChecks.end();++it) {
                    ++total;
                    if(it.value()->isChecked()) ++selected;
                }
                locked->selectionLabel->setText(tr("Tareas seleccionadas: %1 de %2","Selected tasks: %1 of %2").arg(selected).arg(total));
            };
            for(auto it=state->taskChecks.begin();it!=state->taskChecks.end();++it) {
                const QString id=it.key();
                QObject::connect(it.value(),&QCheckBox::toggled,this,[state,id](bool checked){
                    QSet<QString> selected=state->modeSelections.value(state->currentMode);
                    if(checked) selected.insert(id); else selected.remove(id);
                    state->modeSelections.insert(state->currentMode,selected);
                    state->updateSelection();
                });
            }
            for(const QString &mode:modeIds) {
                QObject::connect(state->modeControls.value(mode),&QPushButton::clicked,this,[state,mode,modeIds,tr](){
                    state->currentMode=mode;
                    for(const QString &id:modeIds)
                        state->modeControls.value(id)->setChecked(id==mode);
                    const QSet<QString> selected=state->modeSelections.value(mode);
                    for(auto it=state->taskChecks.begin();it!=state->taskChecks.end();++it) {
                        const QSignalBlocker blocker(it.value());
                        it.value()->setChecked(selected.contains(it.key()));
                    }
                    if(mode=="automatic")
                        state->modeDescription->setText(tr("Solo se seleccionan temporales seguros y cachés regenerables. Las demás tareas quedan desactivadas.",
                            "Only safe temporary files and regenerable caches are selected. All other tasks remain disabled."));
                    else if(mode=="conservative")
                        state->modeDescription->setText(tr("Limpieza de bajo riesgo. Puedes revisar y modificar cada selección antes de analizar.",
                            "Low-risk cleanup. Review and adjust each selection before analysis."));
                    else if(mode=="balanced")
                        state->modeDescription->setText(tr("Incluye más cachés, residuos y registros. Los elementos delicados requieren revisión.",
                            "Includes more caches, leftovers and logs. Sensitive items require review."));
                    else
                        state->modeDescription->setText(tr("Muestra todas las categorías. Copias, snapshots, paquetes y datos personales requieren revisión individual.",
                            "Shows every category. Backups, snapshots, packages and personal data require individual review."));
                    state->updateSelection();
                });
            }
            state->updateSelection();

            auto *actions=new QHBoxLayout;
            auto *analyze=new QPushButton(tr("Analizar selección","Analyze selection"));
            auto *clean=new QPushButton(tr("Limpiar seleccionados","Clean selected"));
            analyze->setEnabled(true);
            clean->setEnabled(false);
            actions->addWidget(analyze);
            actions->addWidget(clean);
            layout->addLayout(actions);
            auto *analysisNote=label(tr(
                "El análisis inicial es de solo lectura. Comprueba temporales antiguos y caché de miniaturas; la eliminación seguirá bloqueada hasta validar uso activo, permisos y dependencias.",
                "The initial scan is read-only. It checks temporary files, persistent temporary files in /var/tmp and thumbnail cache; /var/tmp candidates cannot be selected for deletion."),
                "font-size:10px;color:#64748b;");
            analysisNote->setWordWrap(true);
            layout->addWidget(analysisNote);
            QObject::connect(analyze,&QPushButton::clicked,this,[this,state,tr](){
                const QString cleanupHome=[](){
                    if(geteuid()==0) {
                        const char *sudoUser=std::getenv("SUDO_USER");
                        if(sudoUser && *sudoUser) {
                            struct passwd *entry=getpwnam(sudoUser);
                            if(entry && entry->pw_dir && *entry->pw_dir)
                                return QString::fromLocal8Bit(entry->pw_dir);
                        }
                    }
                    return QDir::homePath();
                }();
                struct Candidate {
                    QString path;
                    QString kind;
                    QDateTime modified;
                    QString ownerHome;
                    quint64 device=0, inode=0, size=0, ownerUid=0;
                    qint64 mtimeSec=0, mtimeNsec=0, ctimeSec=0, ctimeNsec=0;
                    bool identityValid=false;
                };
                QList<Candidate> candidates;
                QStringList skipped;
                const auto addTree=[&](const QString &root,const QString &kind,bool directories,const QString &ownerHome=QString()){
                    QDir base(root);
                    if(!base.exists()) { skipped<<root+tr(" (no disponible)"," (unavailable)"); return; }
                    QDirIterator it(root,directories?QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden:
                        QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDirIterator::Subdirectories);
                    while(it.hasNext() && candidates.size()<5000) {
                        const QString path=it.next();
                        if(path.contains(QStringLiteral("/.airbotz-distfile-quarantine/"))) continue;
                        const QFileInfo info=it.fileInfo();
                        if(info.isSymLink() || (directories?!info.isDir():!info.isFile())) continue;
                        if(directories && !QDir(path).entryList(
                            QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System).isEmpty()) continue;
                        struct stat snapshot;
                        const QByteArray nativePath=QFile::encodeName(path);
                        if(lstat(nativePath.constData(),&snapshot)!=0) continue;
                        Candidate candidate;
                        candidate.path=path;
                        candidate.kind=kind;
                        // Keep the displayed/filter timestamp bound to the same
                        // lstat snapshot used for the deletion identity.
                        const qint64 snapshotMsecs=
                            static_cast<qint64>(snapshot.st_mtim.tv_sec)*1000LL+
                            static_cast<qint64>(snapshot.st_mtim.tv_nsec/1000000L);
                        candidate.modified=QDateTime::fromMSecsSinceEpoch(snapshotMsecs).toLocalTime();
                        candidate.ownerHome=ownerHome;
                        candidate.device=static_cast<quint64>(snapshot.st_dev);
                        candidate.inode=static_cast<quint64>(snapshot.st_ino);
                        candidate.size=static_cast<quint64>(snapshot.st_size);
                        candidate.ownerUid=static_cast<quint64>(snapshot.st_uid);
                        candidate.mtimeSec=static_cast<qint64>(snapshot.st_mtim.tv_sec);
                        candidate.mtimeNsec=static_cast<qint64>(snapshot.st_mtim.tv_nsec);
                        candidate.ctimeSec=static_cast<qint64>(snapshot.st_ctim.tv_sec);
                        candidate.ctimeNsec=static_cast<qint64>(snapshot.st_ctim.tv_nsec);
                        candidate.identityValid=true;
                        candidates.append(candidate);
                    }
                };
                const QSet<QString> selected=state->modeSelections.value(state->currentMode);
                if(selected.contains("tmp_files"))
                    addTree(QStringLiteral("/tmp"),tr("Temporal","Temporary"),false);
                if(selected.contains("tmp_empty_dirs"))
                    addTree(QStringLiteral("/tmp"),tr("Directorio vacío","Empty directory"),true);
                if(selected.contains("thumbnails"))
                    addTree(cleanupHome+QStringLiteral("/.cache/thumbnails"),
                        tr("Miniaturas regenerables","Regenerable thumbnails"),false,cleanupHome);
                if(selected.contains("app_cache")) {
                    // Only scan well-known, regenerable application cache directories.
                    // Never recurse through the complete ~/.cache tree.
                    const QStringList appCacheNames={
                        QStringLiteral("fontconfig"),
                        QStringLiteral("mesa_shader_cache"),
                        QStringLiteral("mesa_shader_cache_db"),
                        QStringLiteral("gstreamer-1.0"),
                        QStringLiteral("qtshadercache")
                    };
                    struct AppCacheHome { QString path; };
                    QList<AppCacheHome> appCacheHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const AppCacheHome &known:appCacheHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) appCacheHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedAppCacheRoots;
                    for(const AppCacheHome &user:appCacheHomes) {
                        const QString canonicalHome=QFileInfo(user.path).canonicalFilePath();
                        const QString cacheParentPath=user.path+QStringLiteral("/.cache");
                        const QFileInfo cacheParentInfo(cacheParentPath);
                        const QString canonicalCacheParent=cacheParentInfo.canonicalFilePath();
                        if(canonicalHome.isEmpty() || cacheParentInfo.isSymLink() ||
                            canonicalCacheParent!=QDir(canonicalHome).filePath(QStringLiteral(".cache")))
                            continue;
                        for(const QString &name:appCacheNames) {
                            const QString root=QDir(cacheParentPath).filePath(name);
                            const QFileInfo rootInfo(root);
                            const QString canonical=rootInfo.canonicalFilePath();
                            if(rootInfo.isSymLink() || canonical.isEmpty() ||
                                canonical!=QDir(canonicalCacheParent).filePath(name) ||
                                scannedAppCacheRoots.contains(canonical))
                                continue;
                            scannedAppCacheRoots.insert(canonical);
                            addTree(canonical,tr("Caché de aplicación","Application cache"),
                                false,user.path);
                        }
                    }
                }
                if(selected.contains("build_cache")) {
                    // Only inspect ccache's regenerable per-user cache locations.
                    // Never touch build trees, source trees, Ports workdirs or distfiles.
                    QList<QString> buildCacheHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        if(!buildCacheHomes.contains(home)) buildCacheHomes.append(home);
                    }
                    endpwent();
                    QSet<QString> scannedBuildRoots;
                    for(const QString &home:buildCacheHomes) {
                        const QString canonicalHome=QFileInfo(home).canonicalFilePath();
                        if(canonicalHome.isEmpty()) continue;
                        for(const QString &relative:{QStringLiteral(".ccache"),QStringLiteral(".cache/ccache")}) {
                            const QString rootPath=QDir(home).filePath(relative);
                            const QFileInfo rootInfo(rootPath);
                            const QString canonical=rootInfo.canonicalFilePath();
                            if(rootInfo.isSymLink() || canonical.isEmpty() ||
                                canonical!=QDir(canonicalHome).filePath(relative) ||
                                scannedBuildRoots.contains(canonical)) continue;
                            scannedBuildRoots.insert(canonical);
                            addTree(canonical,tr("Caché de compilación","Build cache"),false,home);
                        }
                    }
                }
                if(selected.contains("pkg_orphans")) {
                    // pkg autoremove in quiet dry-run mode is the authoritative
                    // read-only inventory of orphaned automatic dependencies.
                    // Keep results informational: package removal is not exposed here.
                    const QString pkgExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("pkg"),
                        {QStringLiteral("/usr/sbin"),QStringLiteral("/usr/local/sbin"),
                         QStringLiteral("/usr/bin"),QStringLiteral("/usr/local/bin")});
                    if(!pkgExecutable.isEmpty()) {
                        QProcess pkgOrphans;
                        pkgOrphans.start(pkgExecutable,{QStringLiteral("autoremove"),
                            QStringLiteral("-n"),QStringLiteral("-q")});
                        if(pkgOrphans.waitForStarted(2000) && pkgOrphans.waitForFinished(10000) &&
                            pkgOrphans.exitStatus()==QProcess::NormalExit && pkgOrphans.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(pkgOrphans.readAllStandardOutput());
                            const QStringList packageLines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                            int foundOrphans=0;
                            bool inventoryLimited=false;
                            for(const QString &line:packageLines) {
                                const QString package=line.trimmed();
                                if(package.isEmpty() || package.size()>256 ||
                                    package.contains(QChar::Null)) continue;
                                if(candidates.size()>=5000) {
                                    inventoryLimited=true;
                                    break;
                                }
                                candidates.append({package,
                                    tr("Dependencia huérfana de pkg (solo información)",
                                       "Orphaned pkg dependency (information only)"),
                                    QDateTime(),QString()});
                                ++foundOrphans;
                            }
                            if(inventoryLimited)
                                skipped<<tr("Inventario limitado a 5.000 elementos",
                                            "Inventory limited to 5,000 items");
                            else if(foundOrphans==0)
                                skipped<<tr("pkg autoremove -n no encontró dependencias huérfanas",
                                            "pkg autoremove -n found no orphaned dependencies");
                        } else {
                            pkgOrphans.kill();
                            pkgOrphans.waitForFinished(300);
                            skipped<<tr("No se pudo completar pkg autoremove -n -q",
                                        "Could not complete pkg autoremove -n -q");
                        }
                    } else {
                        skipped<<tr("No se encontró el ejecutable pkg",
                                    "The pkg executable was not found");
                    }
                }
                if(selected.contains("pkg_stale_cache") || selected.contains("pkg_full_cache")) {
                    // Ask pkg itself which cached archives are stale. This is a dry-run
                    // inventory only; never infer staleness from age or file names.
                    const QString pkgExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("pkg"),
                        {QStringLiteral("/usr/sbin"),QStringLiteral("/usr/local/sbin"),
                         QStringLiteral("/usr/bin"),QStringLiteral("/usr/local/bin")});
                    if(!pkgExecutable.isEmpty()) {
                        QProcess pkgInfo;
                        pkgInfo.start(pkgExecutable,{QStringLiteral("-vv")});
                        if(pkgInfo.waitForStarted(2000) && pkgInfo.waitForFinished(5000) &&
                            pkgInfo.exitStatus()==QProcess::NormalExit && pkgInfo.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(pkgInfo.readAllStandardOutput());
                            const QRegularExpression cacheExpression(
                                QStringLiteral("^\\s*PKG_CACHEDIR\\s*=\\s*\"([^\"]+)\""),
                                QRegularExpression::MultilineOption);
                            const auto match=cacheExpression.match(output);
                            if(match.hasMatch()) {
                                const QString configured=match.captured(1).trimmed();
                                const QFileInfo cacheInfo(configured);
                                const QString canonicalCache=cacheInfo.canonicalFilePath();
                                if(configured.startsWith(QLatin1Char('/')) &&
                                    cacheInfo.isDir() && !cacheInfo.isSymLink() &&
                                    canonicalCache==configured) {
                                    const QString cachePrefix=canonicalCache.endsWith(QDir::separator())?
                                        canonicalCache:canonicalCache+QDir::separator();
                                    QSet<QString> stalePaths;
                                    if(selected.contains("pkg_stale_cache")) {
                                        QProcess pkgClean;
                                        pkgClean.setProcessChannelMode(QProcess::MergedChannels);
                                        pkgClean.start(pkgExecutable,{QStringLiteral("clean"),QStringLiteral("-n")});
                                        if(pkgClean.waitForStarted(2000) && pkgClean.waitForFinished(10000) &&
                                            pkgClean.exitStatus()==QProcess::NormalExit && pkgClean.exitCode()==0) {
                                            const QString cleanOutput=QString::fromLocal8Bit(pkgClean.readAll());
                                            const QStringList cleanLines=cleanOutput.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                                            for(const QString &line:cleanLines) {
                                                const QString path=line.trimmed();
                                                if(!path.startsWith(cachePrefix)) continue;
                                                const QFileInfo info(path);
                                                const QString canonical=info.canonicalFilePath();
                                                if(info.isSymLink() || !info.isFile() ||
                                                    canonical.isEmpty() || !canonical.startsWith(cachePrefix)) continue;
                                                stalePaths.insert(canonical);
                                            }
                                            for(const QString &path:stalePaths) {
                                                if(candidates.size()>=5000) break;
                                                const QFileInfo info(path);
                                                const double bytes=static_cast<double>(info.size());
                                                QString sizeText;
                                                if(bytes>=1024.0*1024.0*1024.0)
                                                    sizeText=QString::number(bytes/(1024.0*1024.0*1024.0),'f',2)+QStringLiteral(" GiB");
                                                else if(bytes>=1024.0*1024.0)
                                                    sizeText=QString::number(bytes/(1024.0*1024.0),'f',2)+QStringLiteral(" MiB");
                                                else if(bytes>=1024.0)
                                                    sizeText=QString::number(bytes/1024.0,'f',1)+QStringLiteral(" KiB");
                                                else
                                                    sizeText=QString::number(info.size())+QStringLiteral(" B");
                                                candidates.append({path,
                                                    tr("Caché pkg obsoleta · %1","Stale pkg cache · %1").arg(sizeText),
                                                    info.lastModified(),QString()});
                                            }
                                            if(stalePaths.isEmpty())
                                                skipped<<tr("pkg clean -n no encontró archivos obsoletos",
                                                            "pkg clean -n found no stale package files");
                                            else if(stalePaths.size()>=5000)
                                                skipped<<tr("Inventario limitado a 5.000 archivos",
                                                            "Inventory limited to 5,000 files");
                                        } else {
                                            pkgClean.kill();
                                            pkgClean.waitForFinished(300);
                                            skipped<<tr("No se pudo completar pkg clean -n",
                                                        "Could not complete pkg clean -n");
                                        }
                                    }
                                    if(selected.contains("pkg_full_cache")) {
                                        QDirIterator cacheIt(canonicalCache,
                                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                                            QDirIterator::Subdirectories);
                                        int cacheFiles=0;
                                        while(cacheIt.hasNext() && candidates.size()<5000) {
                                            const QString path=cacheIt.next();
                                            const QFileInfo info=cacheIt.fileInfo();
                                            if(info.isSymLink() || !info.isFile()) continue;
                                            const QString canonical=info.canonicalFilePath();
                                            if(canonical.isEmpty() || !canonical.startsWith(cachePrefix) ||
                                                stalePaths.contains(canonical)) continue;
                                            const double bytes=static_cast<double>(info.size());
                                            QString sizeText;
                                            if(bytes>=1024.0*1024.0*1024.0)
                                                sizeText=QString::number(bytes/(1024.0*1024.0*1024.0),'f',2)+QStringLiteral(" GiB");
                                            else if(bytes>=1024.0*1024.0)
                                                sizeText=QString::number(bytes/(1024.0*1024.0),'f',2)+QStringLiteral(" MiB");
                                            else if(bytes>=1024.0)
                                                sizeText=QString::number(bytes/1024.0,'f',1)+QStringLiteral(" KiB");
                                            else
                                                sizeText=QString::number(info.size())+QStringLiteral(" B");
                                            candidates.append({canonical,
                                                tr("Caché pkg · %1","pkg cache · %1").arg(sizeText),
                                                info.lastModified(),QString()});
                                            ++cacheFiles;
                                        }
                                        if(cacheFiles==0 && stalePaths.isEmpty())
                                            skipped<<tr("La caché pkg no contiene otros archivos",
                                                        "The pkg cache contains no other files");
                                        else if(candidates.size()>=5000)
                                            skipped<<tr("Inventario limitado a 5.000 archivos",
                                                        "Inventory limited to 5,000 files");
                                    }
                                } else {
                                    skipped<<tr("La ruta PKG_CACHEDIR de pkg no es segura",
                                                "pkg PKG_CACHEDIR path is not safe");
                                }
                            } else {
                                skipped<<tr("pkg -vv no declaró PKG_CACHEDIR",
                                            "pkg -vv did not declare PKG_CACHEDIR");
                            }
                        } else {
                            pkgInfo.kill();
                            pkgInfo.waitForFinished(300);
                            skipped<<tr("No se pudo consultar pkg -vv","Could not query pkg -vv");
                        }
                    } else {
                        skipped<<tr("No se encontró pkg","pkg executable not found");
                    }
                }
                if(selected.contains("pkg_duplicate_archives")) {
                    // Read-only duplicate detection: hash only regular .pkg files,
                    // group by size first, and cap total bytes read to keep the scan bounded.
                    const QString cachePath=QStringLiteral("/var/cache/pkg");
                    const QFileInfo cacheInfo(cachePath);
                    const QString canonicalCache=cacheInfo.canonicalFilePath();
                    if(cacheInfo.isDir() && !cacheInfo.isSymLink() &&
                        canonicalCache==cachePath) {
                        QMap<qint64,QStringList> sameSize;
                        QDirIterator it(canonicalCache,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden,QDirIterator::Subdirectories);
                        int scannedFiles=0;
                        while(it.hasNext() && scannedFiles<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !info.fileName().endsWith(QStringLiteral(".pkg"),Qt::CaseInsensitive) ||
                                info.size()<=0) continue;
                            sameSize[info.size()].append(path);
                            ++scannedFiles;
                        }
                        qint64 hashedBytes=0;
                        for(auto group=sameSize.cbegin();group!=sameSize.cend();++group) {
                            if(group.value().size()<2) continue;
                            QHash<QByteArray,QStringList> byHash;
                            for(const QString &path:group.value()) {
                                const QFileInfo before(path);
                                if(before.isSymLink() || !before.isFile() ||
                                    before.size()!=group.key() ||
                                    hashedBytes+before.size()>qint64(2)*1024*1024*1024)
                                    continue;
                                QFile file(path);
                                if(!file.open(QIODevice::ReadOnly)) continue;
                                QCryptographicHash hash(QCryptographicHash::Sha256);
                                bool readOk=true;
                                while(!file.atEnd()) {
                                    const QByteArray chunk=file.read(1024*1024);
                                    if(chunk.isEmpty() && file.error()!=QFile::NoError) {
                                        readOk=false;
                                        break;
                                    }
                                    hash.addData(chunk);
                                }
                                const QFileInfo after(path);
                                if(!readOk || after.isSymLink() || !after.isFile() ||
                                    after.size()!=before.size()) continue;
                                hashedBytes+=before.size();
                                byHash[hash.result()].append(path);
                            }
                            for(auto duplicate=byHash.cbegin();duplicate!=byHash.cend();++duplicate) {
                                if(duplicate.value().size()<2) continue;
                                // Keep the first path as the reference copy; show
                                // every additional byte-identical archive as informational.
                                for(int i=1;i<duplicate.value().size() && candidates.size()<5000;++i) {
                                    const QFileInfo info(duplicate.value().at(i));
                                    candidates.append({duplicate.value().at(i),
                                        tr("Paquete duplicado (SHA-256 idéntico, solo información)",
                                           "Duplicate package archive (identical SHA-256, information only)"),
                                        info.lastModified(),QString()});
                                }
                            }
                            if(hashedBytes>=qint64(2)*1024*1024*1024) break;
                        }
                    } else {
                        skipped<<tr("No se encontró una caché pkg segura en /var/cache/pkg",
                                    "No safe pkg cache found at /var/cache/pkg");
                    }
                }
                if(selected.contains("duplicate_sha")) {
                    // Read-only duplicate inventory in conventional user data and backup roots.
                    // Hash only regular files, group by size first, and bound traversal and I/O.
                    struct DuplicateRoot { QString path; QString ownerHome; };
                    QList<DuplicateRoot> duplicateRoots;
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Pictures"),QStringLiteral("Imágenes"),
                        QStringLiteral("Videos"),QStringLiteral("Vídeos"),
                        QStringLiteral("Music"),QStringLiteral("Música"),
                        QStringLiteral("Backups"),QStringLiteral("backups")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            duplicateRoots.append({QDir(home).filePath(name),home});
                        duplicateRoots.append({QDir(home).filePath(
                            QStringLiteral(".local/share/backups")),home});
                    }
                    endpwent();
                    duplicateRoots.append({QStringLiteral("/var/backups"),QString()});
                    duplicateRoots.append({QStringLiteral("/backup"),QString()});
                    duplicateRoots.append({QStringLiteral("/backups"),QString()});

                    QSet<QString> scannedDuplicateRoots;
                    QMap<qint64,QStringList> sameSize;
                    int scannedDuplicateFiles=0;
                    for(const DuplicateRoot &root:duplicateRoots) {
                        if(scannedDuplicateFiles>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedDuplicateRoots.contains(canonicalRoot))
                            continue;
                        scannedDuplicateRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedDuplicateFiles<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() || info.size()<=0) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator())) continue;
                            sameSize[info.size()].append(canonical);
                            ++scannedDuplicateFiles;
                        }
                    }
                    qint64 hashedBytes=0;
                    int duplicateGroups=0;
                    for(auto group=sameSize.cbegin();group!=sameSize.cend();++group) {
                        if(group.value().size()<2) continue;
                        QHash<QByteArray,QStringList> byHash;
                        for(const QString &path:group.value()) {
                            const QFileInfo before(path);
                            if(before.isSymLink() || !before.isFile() ||
                                before.size()!=group.key() ||
                                hashedBytes+before.size()>qint64(2)*1024*1024*1024)
                                continue;
                            QFile file(path);
                            if(!file.open(QIODevice::ReadOnly)) continue;
                            QCryptographicHash hash(QCryptographicHash::Sha256);
                            bool readOk=true;
                            while(!file.atEnd()) {
                                const QByteArray chunk=file.read(1024*1024);
                                if(chunk.isEmpty() && file.error()!=QFile::NoError) {
                                    readOk=false;
                                    break;
                                }
                                hash.addData(chunk);
                            }
                            const QFileInfo after(path);
                            if(!readOk || after.isSymLink() || !after.isFile() ||
                                after.size()!=before.size()) continue;
                            hashedBytes+=before.size();
                            byHash[hash.result()].append(path);
                        }
                        for(auto duplicate=byHash.cbegin();duplicate!=byHash.cend();++duplicate) {
                            if(duplicate.value().size()<2) continue;
                            ++duplicateGroups;
                            for(const QString &path:duplicate.value()) {
                                if(candidates.size()>=5000) break;
                                const QFileInfo info(path);
                                candidates.append({path,
                                    tr("Archivo idéntico · grupo %1 · SHA-256 · solo inventario",
                                       "Identical file · group %1 · SHA-256 · inventory only")
                                       .arg(duplicateGroups),
                                    info.lastModified(),QString()});
                            }
                        }
                        if(hashedBytes>=qint64(2)*1024*1024*1024 ||
                            candidates.size()>=5000) break;
                    }
                    if(duplicateGroups==0)
                        skipped<<tr("No se encontraron archivos idénticos en las ubicaciones conocidas o se alcanzó el límite de análisis",
                                    "No identical files were found in known locations or the scan limit was reached");
                    if(scannedDuplicateFiles>=5000 || hashedBytes>=qint64(2)*1024*1024*1024)
                        skipped<<tr("Análisis de duplicados limitado a 5.000 archivos y 2 GiB leídos",
                                    "Duplicate scan limited to 5,000 files and 2 GiB read");
                }
                if(selected.contains("duplicate_downloads")) {
                    // Read-only duplicate-download inventory. Compare files with the
                    // same basename and size across conventional Downloads directories,
                    // then verify content with SHA-256 before reporting duplicates.
                    struct DownloadRoot { QString path; QString ownerHome; };
                    QList<DownloadRoot> downloadRoots;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        downloadRoots.append({QDir(home).filePath(QStringLiteral("Downloads")),home});
                        downloadRoots.append({QDir(home).filePath(QStringLiteral("Descargas")),home});
                    }
                    endpwent();

                    QSet<QString> scannedDownloadRoots;
                    QMap<QString,QStringList> sameNameAndSize;
                    int scannedDownloadFiles=0;
                    for(const DownloadRoot &root:downloadRoots) {
                        if(scannedDownloadFiles>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedDownloadRoots.contains(canonicalRoot))
                            continue;
                        scannedDownloadRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedDownloadFiles<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() || info.size()<=0) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator())) continue;
                            const QString key=QString::number(info.size())+
                                QLatin1Char('\t')+info.fileName().toCaseFolded();
                            sameNameAndSize[key].append(canonical);
                            ++scannedDownloadFiles;
                        }
                    }

                    qint64 hashedBytes=0;
                    int duplicateDownloadGroups=0;
                    for(auto group=sameNameAndSize.cbegin();group!=sameNameAndSize.cend();++group) {
                        if(group.value().size()<2) continue;
                        QHash<QByteArray,QStringList> byHash;
                        for(const QString &path:group.value()) {
                            const QFileInfo before(path);
                            if(before.isSymLink() || !before.isFile() ||
                                hashedBytes+before.size()>qint64(2)*1024*1024*1024)
                                continue;
                            QFile file(path);
                            if(!file.open(QIODevice::ReadOnly)) continue;
                            QCryptographicHash hash(QCryptographicHash::Sha256);
                            bool readOk=true;
                            while(!file.atEnd()) {
                                const QByteArray chunk=file.read(1024*1024);
                                if(chunk.isEmpty() && file.error()!=QFile::NoError) {
                                    readOk=false;
                                    break;
                                }
                                hash.addData(chunk);
                            }
                            const QFileInfo after(path);
                            if(!readOk || after.isSymLink() || !after.isFile() ||
                                after.size()!=before.size()) continue;
                            hashedBytes+=before.size();
                            byHash[hash.result()].append(path);
                        }
                        for(auto duplicate=byHash.cbegin();duplicate!=byHash.cend();++duplicate) {
                            if(duplicate.value().size()<2) continue;
                            ++duplicateDownloadGroups;
                            for(const QString &path:duplicate.value()) {
                                if(candidates.size()>=5000) break;
                                const QFileInfo info(path);
                                candidates.append({path,
                                    tr("Descarga duplicada · grupo %1 · SHA-256 · solo inventario",
                                       "Duplicate download · group %1 · SHA-256 · inventory only")
                                       .arg(duplicateDownloadGroups),
                                    info.lastModified(),QString()});
                            }
                        }
                        if(hashedBytes>=qint64(2)*1024*1024*1024 ||
                            candidates.size()>=5000) break;
                    }
                    if(duplicateDownloadGroups==0)
                        skipped<<tr("No se encontraron descargas idénticas con el mismo nombre en las carpetas conocidas",
                                    "No identical downloads with the same name were found in known folders");
                    if(scannedDownloadFiles>=5000 ||
                        hashedBytes>=qint64(2)*1024*1024*1024)
                        skipped<<tr("Análisis de descargas limitado a 5.000 archivos y 2 GiB leídos",
                                    "Download scan limited to 5,000 files and 2 GiB read");
                }
                if(selected.contains("large_old_files")) {
                    // Read-only inventory of large files with no recent modification.
                    // Access time is intentionally not used because atime may be disabled
                    // or updated by scanning itself on some filesystems.
                    struct LargeFileRoot { QString path; };
                    QList<LargeFileRoot> largeRoots;
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Pictures"),QStringLiteral("Imágenes"),
                        QStringLiteral("Videos"),QStringLiteral("Vídeos"),
                        QStringLiteral("Music"),QStringLiteral("Música"),
                        QStringLiteral("Backups"),QStringLiteral("backups"),
                        QStringLiteral(".local/share/backups")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            largeRoots.append({QDir(home).filePath(name)});
                    }
                    endpwent();
                    largeRoots.append({QStringLiteral("/var/backups")});
                    largeRoots.append({QStringLiteral("/backup")});
                    largeRoots.append({QStringLiteral("/backups")});

                    const QDateTime cutoff=QDateTime::currentDateTime().addDays(-90);
                    const qint64 minimumBytes=qint64(100)*1024*1024;
                    QSet<QString> scannedLargeRoots;
                    QSet<QString> reportedLargeFiles;
                    int scannedLargeFiles=0;
                    for(const LargeFileRoot &root:largeRoots) {
                        if(scannedLargeFiles>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedLargeRoots.contains(canonicalRoot))
                            continue;
                        scannedLargeRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedLargeFiles<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedLargeFiles.contains(canonical)) continue;
                            ++scannedLargeFiles;
                            if(info.size()<minimumBytes ||
                                !info.lastModified().isValid() ||
                                info.lastModified()>cutoff) continue;
                            reportedLargeFiles.insert(canonical);
                            const double bytes=static_cast<double>(info.size());
                            QString sizeText;
                            if(bytes>=1024.0*1024.0*1024.0)
                                sizeText=QString::number(bytes/(1024.0*1024.0*1024.0),'f',2)+QStringLiteral(" GiB");
                            else
                                sizeText=QString::number(bytes/(1024.0*1024.0),'f',1)+QStringLiteral(" MiB");
                            candidates.append({canonical,
                                tr("Archivo grande sin cambios en 90 días · %1 · solo inventario",
                                   "Large file unchanged for 90 days · %1 · inventory only")
                                   .arg(sizeText),
                                info.lastModified(),QString()});
                            if(candidates.size()>=5000) break;
                        }
                    }
                    if(reportedLargeFiles.isEmpty())
                        skipped<<tr("No se encontraron archivos de al menos 100 MiB sin modificaciones en 90 días en las ubicaciones conocidas",
                                    "No files of at least 100 MiB unchanged for 90 days were found in known locations");
                    if(scannedLargeFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de archivos grandes limitado a 5.000 archivos",
                                    "Large-file inventory limited to 5,000 files");
                }
                if(selected.contains("invalid_owner")) {
                    // Read-only inventory of files whose numeric UID or GID has no
                    // corresponding local account/group entry. Do not infer ownership
                    // from names and never change ownership automatically.
                    QStringList ownerRoots={
                        QStringLiteral("/var/backups"),QStringLiteral("/backup"),
                        QStringLiteral("/backups"),QStringLiteral("/var/tmp"),
                        QStringLiteral("/tmp")
                    };
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Pictures"),QStringLiteral("Imágenes"),
                        QStringLiteral("Videos"),QStringLiteral("Vídeos"),
                        QStringLiteral("Music"),QStringLiteral("Música"),
                        QStringLiteral("Backups"),QStringLiteral("backups"),
                        QStringLiteral(".local/share/backups")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            ownerRoots.append(QDir(home).filePath(name));
                    }
                    endpwent();

                    QSet<QString> scannedOwnerRoots;
                    QSet<QString> reportedOwnerFiles;
                    int scannedOwnerFiles=0;
                    for(const QString &root:ownerRoots) {
                        if(scannedOwnerFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedOwnerRoots.contains(canonicalRoot))
                            continue;
                        scannedOwnerRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedOwnerFiles<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedOwnerFiles.contains(canonical)) continue;
                            ++scannedOwnerFiles;
                            struct passwd *owner=getpwuid(static_cast<uid_t>(info.ownerId()));
                            struct group *group=getgrgid(static_cast<gid_t>(info.groupId()));
                            if(owner && group) continue;
                            reportedOwnerFiles.insert(canonical);
                            const QString ownerText=owner
                                ? QString::fromLocal8Bit(owner->pw_name)
                                : QStringLiteral("UID %1").arg(info.ownerId());
                            const QString groupText=group
                                ? QString::fromLocal8Bit(group->gr_name)
                                : QStringLiteral("GID %1").arg(info.groupId());
                            candidates.append({canonical,
                                tr("Propietario no resuelto · %1 · %2 · solo inventario",
                                   "Unresolved owner · %1 · %2 · inventory only")
                                   .arg(ownerText,groupText),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedOwnerFiles.isEmpty())
                        skipped<<tr("No se encontraron archivos con UID o GID inexistente en las ubicaciones conocidas",
                                    "No files with missing UID or GID entries were found in known locations");
                    if(scannedOwnerFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de propietarios limitado a 5.000 archivos",
                                    "Owner inventory limited to 5,000 files");
                }
                if(selected.contains("abandoned_dirs")) {
                    // Conservative, read-only inventory: only old empty directories
                    // in known personal/archive locations. Empty does not imply disposable.
                    QStringList abandonedRoots={
                        QStringLiteral("/var/backups"),QStringLiteral("/backup"),
                        QStringLiteral("/backups")
                    };
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Pictures"),QStringLiteral("Imágenes"),
                        QStringLiteral("Videos"),QStringLiteral("Vídeos"),
                        QStringLiteral("Music"),QStringLiteral("Música"),
                        QStringLiteral("Backups"),QStringLiteral("backups"),
                        QStringLiteral(".local/share/backups")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            abandonedRoots.append(QDir(home).filePath(name));
                    }
                    endpwent();

                    QSet<QString> scannedAbandonedRoots;
                    QSet<QString> reportedAbandonedDirs;
                    const QDateTime cutoff=QDateTime::currentDateTime().addDays(-180);
                    int scannedAbandonedDirs=0;
                    for(const QString &root:abandonedRoots) {
                        if(scannedAbandonedDirs>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedAbandonedRoots.contains(canonicalRoot))
                            continue;
                        scannedAbandonedRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Dirs|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedAbandonedDirs<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isDir() ||
                                info.lastModified()>cutoff) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedAbandonedDirs.contains(canonical)) continue;
                            ++scannedAbandonedDirs;
                            const QStringList entries=QDir(canonical).entryList(
                                QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System);
                            if(!entries.isEmpty()) continue;
                            reportedAbandonedDirs.insert(canonical);
                            candidates.append({canonical,
                                tr("Directorio vacío antiguo · >180 días · solo inventario",
                                   "Old empty directory · >180 days · inventory only"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedAbandonedDirs.isEmpty())
                        skipped<<tr("No se encontraron directorios vacíos con más de 180 días en las ubicaciones conocidas",
                                    "No empty directories older than 180 days were found in known locations");
                    if(scannedAbandonedDirs>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de directorios limitado a 5.000 entradas",
                                    "Directory inventory limited to 5,000 entries");
                }
                if(selected.contains("old_installers")) {
                    // Read-only inventory of downloaded installer packages/scripts.
                    // Filename and extension are heuristics; no package is presumed obsolete.
                    QStringList installerRoots={
                        QStringLiteral("/var/cache"),QStringLiteral("/var/tmp"),
                        QStringLiteral("/tmp")
                    };
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            installerRoots.append(QDir(home).filePath(name));
                    }
                    endpwent();

                    QSet<QString> scannedInstallerRoots;
                    QSet<QString> reportedInstallers;
                    int scannedInstallerFiles=0;
                    const QRegularExpression installerName(
                        QStringLiteral("(install|installer|setup|freebsd)"),
                        QRegularExpression::CaseInsensitiveOption);
                    const QStringList installerSuffixes={
                        QStringLiteral(".pkg"),QStringLiteral(".txz"),
                        QStringLiteral(".tar.gz"),QStringLiteral(".tar.xz"),
                        QStringLiteral(".tar.zst"),QStringLiteral(".sh"),
                        QStringLiteral(".run"),QStringLiteral(".bin")
                    };
                    for(const QString &root:installerRoots) {
                        if(scannedInstallerFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedInstallerRoots.contains(canonicalRoot))
                            continue;
                        scannedInstallerRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedInstallerFiles<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedInstallers.contains(canonical)) continue;
                            const QString fileName=info.fileName();
                            const QString lower=fileName.toLower();
                            bool installerSuffix=false;
                            for(const QString &suffix:installerSuffixes)
                                if(lower.endsWith(suffix)) { installerSuffix=true; break; }
                            if(!installerSuffix || !installerName.match(fileName).hasMatch())
                                continue;
                            ++scannedInstallerFiles;
                            reportedInstallers.insert(canonical);
                            candidates.append({canonical,
                                tr("Posible instalador descargado · clasificación por nombre · solo inventario",
                                   "Possible downloaded installer · filename classification · inventory only"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedInstallers.isEmpty())
                        skipped<<tr("No se encontraron posibles instaladores en las ubicaciones conocidas",
                                    "No possible installers were found in known locations");
                    if(scannedInstallerFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de instaladores limitado a 5.000 archivos",
                                    "Installer inventory limited to 5,000 files");
                }
                if(selected.contains("package_extracts")) {
                    // Read-only inventory of directories carrying package-extraction
                    // manifests. Do not scan active install prefixes or build trees.
                    QStringList extractionRoots={
                        QStringLiteral("/tmp"),QStringLiteral("/var/tmp"),
                        QStringLiteral("/var/backups"),QStringLiteral("/backup"),
                        QStringLiteral("/backups")
                    };
                    const QStringList personalDirs={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Backups"),QStringLiteral("backups")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            extractionRoots.append(QDir(home).filePath(name));
                    }
                    endpwent();

                    QSet<QString> scannedExtractionRoots;
                    QSet<QString> reportedExtractionDirs;
                    int scannedExtractionDirs=0;
                    const QStringList manifestNames={
                        QStringLiteral("+MANIFEST"),QStringLiteral("+COMPACT_MANIFEST"),
                        QStringLiteral("+MTREE_DIRS"),QStringLiteral(".PKGINFO")
                    };
                    for(const QString &root:extractionRoots) {
                        if(scannedExtractionDirs>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedExtractionRoots.contains(canonicalRoot))
                            continue;
                        scannedExtractionRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Dirs|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedExtractionDirs<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isDir()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedExtractionDirs.contains(canonical)) continue;
                            ++scannedExtractionDirs;
                            bool hasManifest=false;
                            for(const QString &manifest:manifestNames) {
                                const QFileInfo manifestInfo(QDir(canonical).filePath(manifest));
                                if(manifestInfo.isFile() && !manifestInfo.isSymLink()) {
                                    hasManifest=true;
                                    break;
                                }
                            }
                            if(!hasManifest) continue;
                            reportedExtractionDirs.insert(canonical);
                            candidates.append({canonical,
                                tr("Directorio con manifiesto de paquete · posible extracción · solo inventario",
                                   "Directory with package manifest · possible extraction · inventory only"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedExtractionDirs.isEmpty())
                        skipped<<tr("No se encontraron manifiestos de paquetes extraídos en las ubicaciones conocidas",
                                    "No extracted package manifests were found in known locations");
                    if(scannedExtractionDirs>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de extracciones limitado a 5.000 directorios",
                                    "Package extraction inventory limited to 5,000 directories");
                }
                if(selected.contains("old_reports")) {
                    // Read-only inventory of old report/export files in conventional
                    // personal folders. Names and extensions are heuristics, not proof
                    // that a file is obsolete. Never expose these candidates for deletion.
                    struct ReportRoot { QString path; };
                    QList<ReportRoot> reportRoots;
                    const QStringList personalDirs={
                        QStringLiteral("Documents"),QStringLiteral("Documentos"),
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("Desktop"),QStringLiteral("Escritorio"),
                        QStringLiteral("Reports"),QStringLiteral("Informes"),
                        QStringLiteral("Exports"),QStringLiteral("Exportaciones")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            reportRoots.append({QDir(home).filePath(name)});
                    }
                    endpwent();

                    const QRegularExpression reportName(
                        QStringLiteral("(^|[-_. ])(report|reports|export|exports|audit|auditoria|informe|informes|exportacion|exportaciones|scan|scans|diagnostic|diagnostics|summary|resumen)([-_. ]|$)"),
                        QRegularExpression::CaseInsensitiveOption);
                    const QStringList reportSuffixes={
                        QStringLiteral(".csv"),QStringLiteral(".json"),
                        QStringLiteral(".html"),QStringLiteral(".htm"),
                        QStringLiteral(".xml"),QStringLiteral(".pdf"),
                        QStringLiteral(".txt"),QStringLiteral(".log"),
                        QStringLiteral(".xlsx"),QStringLiteral(".ods"),
                        QStringLiteral(".zip"),QStringLiteral(".tar.gz"),
                        QStringLiteral(".tar.xz"),QStringLiteral(".tar.zst")
                    };
                    const QDateTime reportCutoff=QDateTime::currentDateTime().addDays(-90);
                    QSet<QString> scannedReportRoots;
                    QSet<QString> reportedFiles;
                    int scannedReportFiles=0;
                    for(const ReportRoot &root:reportRoots) {
                        if(scannedReportFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedReportRoots.contains(canonicalRoot))
                            continue;
                        scannedReportRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedReportFiles<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                info.lastModified()>reportCutoff) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedFiles.contains(canonical)) continue;
                            const QString fileName=info.fileName();
                            const QString lower=fileName.toLower();
                            bool reportSuffix=false;
                            for(const QString &suffix:reportSuffixes)
                                if(lower.endsWith(suffix)) { reportSuffix=true; break; }
                            if(!reportSuffix || !reportName.match(fileName).hasMatch()) continue;
                            ++scannedReportFiles;
                            reportedFiles.insert(canonical);
                            candidates.append({canonical,
                                tr("Posible informe o exportación antigua (>90 días) · solo inventario",
                                   "Possible old report or export (>90 days) · inventory only"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedFiles.isEmpty())
                        skipped<<tr("No se encontraron informes o exportaciones de más de 90 días en las carpetas personales conocidas",
                                    "No reports or exports older than 90 days were found in known personal folders");
                    if(scannedReportFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de informes limitado a 5.000 archivos",
                                    "Report inventory limited to 5,000 files");
                }
                if(selected.contains("vm_images")) {
                    // Read-only inventory of old virtual-machine disk image files in
                    // conventional VM storage roots. File age does not prove inactivity.
                    struct VmImageRoot { QString path; };
                    QList<VmImageRoot> vmImageRoots={
                        {QStringLiteral("/var/vm")},
                        {QStringLiteral("/usr/local/vms")},
                        {QStringLiteral("/usr/local/var/vms")}
                    };
                    const QStringList personalDirs={
                        QStringLiteral("VirtualBox VMs"),QStringLiteral("VMs"),
                        QStringLiteral("vms"),QStringLiteral(".bhyve")
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:personalDirs)
                            vmImageRoots.append({QDir(home).filePath(name)});
                    }
                    endpwent();

                    const QStringList vmImageSuffixes={
                        QStringLiteral(".qcow2"),QStringLiteral(".qcow"),
                        QStringLiteral(".raw"),QStringLiteral(".vdi"),
                        QStringLiteral(".vmdk"),QStringLiteral(".vhd"),
                        QStringLiteral(".vhdx"),QStringLiteral(".img"),
                        QStringLiteral(".hdd")
                    };
                    const QDateTime vmImageCutoff=QDateTime::currentDateTime().addDays(-180);
                    QSet<QString> scannedVmImageRoots;
                    QSet<QString> reportedVmImages;
                    int scannedVmImageFiles=0;
                    for(const VmImageRoot &root:vmImageRoots) {
                        if(scannedVmImageFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedVmImageRoots.contains(canonicalRoot))
                            continue;
                        scannedVmImageRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedVmImageFiles<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                info.lastModified()>vmImageCutoff) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedVmImages.contains(canonical)) continue;
                            const QString lower=info.fileName().toLower();
                            bool imageSuffix=false;
                            for(const QString &suffix:vmImageSuffixes)
                                if(lower.endsWith(suffix)) { imageSuffix=true; break; }
                            if(!imageSuffix) continue;
                            ++scannedVmImageFiles;
                            reportedVmImages.insert(canonical);
                            candidates.append({canonical,
                                tr("Posible imagen de máquina virtual antigua (>180 días) · solo inventario; la fecha no demuestra que esté inactiva",
                                   "Possible old virtual-machine image (>180 days) · inventory only; age does not prove inactivity"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedVmImages.isEmpty())
                        skipped<<tr("No se encontraron imágenes de máquinas virtuales de más de 180 días en las ubicaciones conocidas",
                                    "No virtual-machine images older than 180 days were found in known locations");
                    if(scannedVmImageFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de imágenes de máquinas virtuales limitado a 5.000 archivos",
                                    "Virtual-machine image inventory limited to 5,000 files");
                }
                if(selected.contains("core_dumps")) {
                    // Read-only inventory of conventional application core-dump names.
                    // Core files may be configured elsewhere; this is not a full-system search.
                    struct CoreDumpRoot { QString path; };
                    QList<CoreDumpRoot> coreDumpRoots={
                        {QStringLiteral("/var/crash")},
                        {QStringLiteral("/var/coredumps")},
                        {QStringLiteral("/var/core")},
                        {QStringLiteral("/tmp")},
                        {QStringLiteral("/var/tmp")}
                    };
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        coreDumpRoots.append({home});
                    }
                    endpwent();

                    QSet<QString> scannedCoreDumpRoots;
                    QSet<QString> reportedCoreDumps;
                    int scannedCoreDumpFiles=0;
                    for(const CoreDumpRoot &root:coreDumpRoots) {
                        if(scannedCoreDumpFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root.path);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedCoreDumpRoots.contains(canonicalRoot))
                            continue;
                        scannedCoreDumpRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedCoreDumpFiles<5000 &&
                            candidates.size()<5000) {
                            const QString path=it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedCoreDumps.contains(canonical)) continue;
                            const QString lower=info.fileName().toLower();
                            const bool coreName=lower==QStringLiteral("core") ||
                                lower.startsWith(QStringLiteral("core.")) ||
                                lower.endsWith(QStringLiteral(".core")) ||
                                lower.contains(QStringLiteral(".core."));
                            if(!coreName) continue;
                            ++scannedCoreDumpFiles;
                            reportedCoreDumps.insert(canonical);
                            candidates.append({canonical,
                                tr("Posible volcado de memoria de aplicación · solo inventario; verificar antes de cualquier acción",
                                   "Possible application core dump · inventory only; verify before any action"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedCoreDumps.isEmpty())
                        skipped<<tr("No se encontraron nombres de volcados de memoria en /var/crash, /var/coredumps, /var/core, /tmp, /var/tmp ni en los directorios personales conocidos",
                                    "No core-dump filenames were found in /var/crash, /var/coredumps, /var/core, /tmp, /var/tmp or known home directories");
                    if(scannedCoreDumpFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de volcados de memoria limitado a 5.000 archivos",
                                    "Core-dump inventory limited to 5,000 files");
                }
                if(selected.contains("debug_temp")) {
                    // Read-only inventory of explicitly named debug artifacts in temporary roots.
                    // Generic temporary files and ordinary logs remain in their own categories.
                    QStringList debugRoots={QStringLiteral("/tmp"),QStringLiteral("/var/tmp")};
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        debugRoots.append(home);
                    }
                    endpwent();

                    const QRegularExpression debugArtifactName(
                        QStringLiteral("^(debug[-_.](output|dump|trace|session|report)([-_.].*)?|"
                            "(output|dump|trace|session|report)[-_.]debug([-_.].*)?|"
                            ".*\\.debug\\.(out|log|txt|trace)|"
                            "debug\\.(out|log|txt|trace))$"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedDebugRoots;
                    QSet<QString> reportedDebugArtifacts;
                    int scannedDebugFiles=0;
                    for(const QString &root:debugRoots) {
                        if(scannedDebugFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedDebugRoots.contains(canonicalRoot))
                            continue;
                        scannedDebugRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedDebugFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !debugArtifactName.match(info.fileName()).hasMatch()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedDebugArtifacts.contains(canonical)) continue;
                            ++scannedDebugFiles;
                            reportedDebugArtifacts.insert(canonical);
                            candidates.append({canonical,
                                tr("Artefacto temporal de depuración · solo inventario; revisar antes de cualquier acción",
                                   "Temporary debug artifact · inventory only; review before any action"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedDebugArtifacts.isEmpty())
                        skipped<<tr("No se encontraron artefactos con nombres explícitos de depuración en /tmp, /var/tmp ni en los directorios personales conocidos",
                                    "No explicitly named debug artifacts were found in /tmp, /var/tmp or known home directories");
                    if(scannedDebugFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de temporales de depuración limitado a 5.000 archivos",
                                    "Debug-temporary inventory limited to 5,000 files");
                }
                if(selected.contains("vm_diagnostics")) {
                    // Read-only inventory of explicitly named VM diagnostic logs.
                    // VM disk images and active VM state are not treated as diagnostics.
                    QStringList vmDiagnosticRoots={
                        QStringLiteral("/var/log"),QStringLiteral("/var/tmp")};
                    const QStringList vmDiagnosticHomeDirs={
                        QStringLiteral("VirtualBox VMs"),QStringLiteral("VMs"),
                        QStringLiteral("vms"),QStringLiteral(".bhyve"),
                        QStringLiteral(".VirtualBox"),QStringLiteral(".config/VirtualBox"),
                        QStringLiteral(".vmware")};
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &name:vmDiagnosticHomeDirs) {
                            const QString candidate=QDir(home).filePath(name);
                            const QFileInfo candidateInfo(candidate);
                            if(candidateInfo.isDir() && !candidateInfo.isSymLink())
                                vmDiagnosticRoots.append(candidate);
                        }
                    }
                    endpwent();

                    const QRegularExpression vmDiagnosticName(
                        QStringLiteral("^(VBox\\.log(\\.[0-9]+)?|VBoxHardening\\.log|"
                            "vmware\\.log|vmware-[^/]+\\.log|"
                            "bhyve[-_.].*\\.(log|out|txt)|"
                            "qemu[-_.].*\\.(log|out|txt)|"
                            "virtualbox[-_.].*(log|out|txt)|"
                            ".*(vm|virtualbox|bhyve|qemu|vmware)[-_. ]?"
                            "(diagnostic|debug|trace|log)([-_.].*)?)$"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedVmDiagnosticRoots;
                    QSet<QString> reportedVmDiagnostics;
                    int scannedVmDiagnosticFiles=0;
                    for(const QString &root:vmDiagnosticRoots) {
                        if(scannedVmDiagnosticFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedVmDiagnosticRoots.contains(canonicalRoot))
                            continue;
                        scannedVmDiagnosticRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedVmDiagnosticFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !vmDiagnosticName.match(info.fileName()).hasMatch()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedVmDiagnostics.contains(canonical)) continue;
                            ++scannedVmDiagnosticFiles;
                            reportedVmDiagnostics.insert(canonical);
                            candidates.append({canonical,
                                tr("Registro de diagnóstico de máquina virtual · solo inventario; revisar antes de cualquier acción",
                                   "Virtual-machine diagnostic log · inventory only; review before any action"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedVmDiagnostics.isEmpty())
                        skipped<<tr("No se encontraron registros con nombres explícitos de diagnóstico de máquinas virtuales en las ubicaciones conocidas",
                                    "No explicitly named virtual-machine diagnostic logs were found in known locations");
                    if(scannedVmDiagnosticFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de diagnósticos de máquinas virtuales limitado a 5.000 archivos",
                                    "Virtual-machine diagnostic inventory limited to 5,000 files");
                }
                if(selected.contains("database_dumps")) {
                    // Read-only inventory of likely database export/dump files.
                    // Search conventional backup/export locations only; never inspect live database directories.
                    QStringList databaseDumpRoots={
                        QStringLiteral("/var/backups"),QStringLiteral("/backup"),
                        QStringLiteral("/backups")};
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        for(const QString &folder:QStringList{
                            QStringLiteral("Backups"),QStringLiteral("backups"),
                            QStringLiteral("Documents"),QStringLiteral("Downloads"),
                            QStringLiteral("Escritorio"),QStringLiteral("Descargas")}) {
                            const QString candidate=QDir(home).filePath(folder);
                            const QFileInfo folderInfo(candidate);
                            if(folderInfo.isDir() && !folderInfo.isSymLink())
                                databaseDumpRoots.append(candidate);
                        }
                    }
                    endpwent();

                    const QRegularExpression databaseDumpName(
                        QStringLiteral(".*(database|db[-_. ]?(dump|backup|export)|"
                            "(dump|backup|export)[-_. ]?(database|db)|"
                            "mysql|mariadb|postgres(ql)?|mongod(b)?|redis|sqlite).*"),
                        QRegularExpression::CaseInsensitiveOption);
                    const QRegularExpression databaseDumpExtension(
                        QStringLiteral(".*\\.(sql(\\.(gz|bz2|xz|zst))?|dump(\\.(gz|bz2|xz|zst))?|"
                            "sqlite(3)?|db3?|bak|backup)$"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedDatabaseDumpRoots;
                    QSet<QString> reportedDatabaseDumps;
                    int scannedDatabaseDumpFiles=0;
                    for(const QString &root:databaseDumpRoots) {
                        if(scannedDatabaseDumpFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedDatabaseDumpRoots.contains(canonicalRoot))
                            continue;
                        scannedDatabaseDumpRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedDatabaseDumpFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString filename=info.fileName();
                            const bool explicitDatabaseName=databaseDumpName.match(filename).hasMatch();
                            const bool sqlExport=QRegularExpression(
                                QStringLiteral(".*\\.sql(\\.(gz|bz2|xz|zst))?$"),
                                QRegularExpression::CaseInsensitiveOption).match(filename).hasMatch();
                            const bool databaseExtension=databaseDumpExtension.match(filename).hasMatch();
                            if(!sqlExport && !(explicitDatabaseName && databaseExtension)) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedDatabaseDumps.contains(canonical)) continue;
                            ++scannedDatabaseDumpFiles;
                            reportedDatabaseDumps.insert(canonical);
                            candidates.append({canonical,
                                tr("Posible volcado o exportación de base de datos · solo inventario; no borrar sin verificar",
                                   "Possible database dump or export · inventory only; do not delete without verification"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedDatabaseDumps.isEmpty())
                        skipped<<tr("No se encontraron posibles volcados de bases de datos en las ubicaciones habituales de copias, documentos y descargas",
                                    "No possible database dumps were found in conventional backup, document and download locations");
                    if(scannedDatabaseDumpFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de volcados de bases de datos limitado a 5.000 archivos",
                                    "Database-dump inventory limited to 5,000 files");
                }
                if(selected.contains("failed_update_logs")) {
                    // Read-only inventory of update-related log artifacts.
                    // Do not infer failure from filenames; these are candidates for review only.
                    const QStringList updateLogRoots={
                        QStringLiteral("/var/log"),QStringLiteral("/var/db/freebsd-update")};
                    const QRegularExpression updateLogName(
                        QStringLiteral(".*(freebsd[-_. ]?update|pkg[-_. ]?(upgrade|update)|"
                            "(upgrade|update)[-_. ]?(error|failure|failed|log)|"
                            "(error|failure|failed)[-_. ]?(upgrade|update)).*"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedUpdateRoots;
                    QSet<QString> reportedUpdateLogs;
                    int scannedUpdateLogFiles=0;
                    for(const QString &root:updateLogRoots) {
                        if(scannedUpdateLogFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedUpdateRoots.contains(canonicalRoot))
                            continue;
                        scannedUpdateRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedUpdateLogFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !updateLogName.match(info.fileName()).hasMatch()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedUpdateLogs.contains(canonical)) continue;
                            ++scannedUpdateLogFiles;
                            reportedUpdateLogs.insert(canonical);
                            candidates.append({canonical,
                                tr("Registro relacionado con actualizaciones · no confirma un fallo; revisar contenido",
                                   "Update-related log · does not confirm a failure; review contents"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedUpdateLogs.isEmpty())
                        skipped<<tr("No se encontraron archivos de registro con nombres relacionados con actualizaciones en /var/log ni /var/db/freebsd-update",
                                    "No update-related log filenames were found in /var/log or /var/db/freebsd-update");
                    if(scannedUpdateLogFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de registros de actualización limitado a 5.000 archivos",
                                    "Update-log inventory limited to 5,000 files");
                }
                if(selected.contains("service_diagnostics")) {
                    // Read-only inventory of explicitly named service diagnostic artifacts.
                    // Ordinary service logs are not treated as disposable diagnostics.
                    const QStringList serviceDiagnosticRoots={
                        QStringLiteral("/var/log"),QStringLiteral("/var/tmp")};
                    const QRegularExpression diagnosticName(
                        QStringLiteral(".*(service[-_. ]?diagnostic|diagnostic[-_. ]?service|"
                            "service[-_. ]?debug|debug[-_. ]?service|service[-_. ]?trace|"
                            "trace[-_. ]?service).*"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedDiagnosticRoots;
                    QSet<QString> reportedServiceDiagnostics;
                    int scannedServiceDiagnosticFiles=0;
                    for(const QString &root:serviceDiagnosticRoots) {
                        if(scannedServiceDiagnosticFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedDiagnosticRoots.contains(canonicalRoot))
                            continue;
                        scannedDiagnosticRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedServiceDiagnosticFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !diagnosticName.match(info.fileName()).hasMatch()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedServiceDiagnostics.contains(canonical)) continue;
                            ++scannedServiceDiagnosticFiles;
                            reportedServiceDiagnostics.insert(canonical);
                            candidates.append({canonical,
                                tr("Artefacto de diagnóstico de servicio · solo inventario; revisar antes de cualquier acción",
                                   "Service diagnostic artifact · inventory only; review before any action"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedServiceDiagnostics.isEmpty())
                        skipped<<tr("No se encontraron artefactos con nombres explícitos de diagnóstico de servicios en /var/log ni /var/tmp",
                                    "No explicitly named service diagnostic artifacts were found in /var/log or /var/tmp");
                    if(scannedServiceDiagnosticFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de diagnósticos de servicios limitado a 5.000 archivos",
                                    "Service-diagnostic inventory limited to 5,000 files");
                }
                if(selected.contains("crash_reports")) {
                    // Read-only inventory of conventional application crash-report files.
                    // This intentionally excludes core payloads and kernel dump names.
                    QStringList crashReportRoots={QStringLiteral("/var/log"),
                        QStringLiteral("/var/crash")};
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        crashReportRoots.append(home);
                    }
                    endpwent();

                    const QRegularExpression crashReportName(
                        QStringLiteral("^(.*\\.(crash|crashreport|crashlog|stackdump|ips|dmp)|"
                            "hs_err_pid[0-9]+\\.log|crash[-_].*\\.(txt|log|json)|"
                            ".*(crashreport|crash-report|crash_report|stacktrace).*\\.(txt|log|json))$"),
                        QRegularExpression::CaseInsensitiveOption);
                    QSet<QString> scannedCrashRoots;
                    QSet<QString> reportedCrashReports;
                    int scannedCrashFiles=0;
                    for(const QString &root:crashReportRoots) {
                        if(scannedCrashFiles>=5000 || candidates.size()>=5000) break;
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedCrashRoots.contains(canonicalRoot))
                            continue;
                        scannedCrashRoots.insert(canonicalRoot);
                        QDirIterator it(canonicalRoot,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(it.hasNext() && scannedCrashFiles<5000 &&
                            candidates.size()<5000) {
                            it.next();
                            const QFileInfo info=it.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !crashReportName.match(info.fileName()).hasMatch()) continue;
                            const QString lower=info.fileName().toLower();
                            if(lower==QStringLiteral("core") || lower.startsWith(QStringLiteral("core.")) ||
                                lower.startsWith(QStringLiteral("vmcore.")) ||
                                lower.startsWith(QStringLiteral("textdump.tar.")) ||
                                lower.startsWith(QStringLiteral("core.txt."))) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                reportedCrashReports.contains(canonical)) continue;
                            ++scannedCrashFiles;
                            reportedCrashReports.insert(canonical);
                            candidates.append({canonical,
                                tr("Informe de fallo de aplicación · solo inventario; revisar contenido y retención",
                                   "Application crash report · inventory only; review content and retention"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedCrashReports.isEmpty())
                        skipped<<tr("No se encontraron informes de fallos con nombres reconocidos en /var/log, /var/crash ni en los directorios personales conocidos",
                                    "No recognized crash-report filenames were found in /var/log, /var/crash or known home directories");
                    if(scannedCrashFiles>=5000 || candidates.size()>=5000)
                        skipped<<tr("Inventario de informes de fallos limitado a 5.000 archivos",
                                    "Crash-report inventory limited to 5,000 files");
                }
                if(selected.contains("kernel_dumps")) {
                    // FreeBSD kernel crash dumps are conventionally retained in /var/crash.
                    // Inventory only the dump payloads; do not include bounds/minfree/info metadata.
                    const QString crashPath=QStringLiteral("/var/crash");
                    const QFileInfo crashInfo(crashPath);
                    const QString canonicalCrash=crashInfo.canonicalFilePath();
                    QSet<QString> reportedKernelDumps;
                    if(crashInfo.isDir() && !crashInfo.isSymLink() &&
                        canonicalCrash==crashPath) {
                        const QRegularExpression dumpName(
                            QStringLiteral("^(vmcore\\.[0-9]+|textdump\\.tar\\.[0-9]+|core\\.txt\\.[0-9]+)$"));
                        const QFileInfoList dumpFiles=QDir(canonicalCrash).entryInfoList(
                            QDir::Files|QDir::Hidden|QDir::System,QDir::Name);
                        for(const QFileInfo &info:dumpFiles) {
                            if(candidates.size()>=5000) break;
                            if(info.isSymLink() || !info.isFile() ||
                                !dumpName.match(info.fileName()).hasMatch()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalCrash+QDir::separator()) ||
                                reportedKernelDumps.contains(canonical)) continue;
                            reportedKernelDumps.insert(canonical);
                            candidates.append({canonical,
                                tr("Volcado del kernel de FreeBSD · solo inventario; requiere revisión manual",
                                   "FreeBSD kernel dump · inventory only; requires manual review"),
                                info.lastModified(),QString()});
                        }
                    }
                    if(reportedKernelDumps.isEmpty())
                        skipped<<tr("No se encontraron volcados vmcore, textdump o core.txt en /var/crash",
                                    "No vmcore, textdump or core.txt dumps were found in /var/crash");
                    if(candidates.size()>=5000)
                        skipped<<tr("Inventario de volcados del kernel limitado a 5.000 archivos",
                                    "Kernel-dump inventory limited to 5,000 files");
                }
                if(selected.contains("pkg_repo_metadata")) {
                    // Repository metadata is inventory-only: pkg owns these files,
                    // so never expose them as selectable cleanup candidates.
                    const QString reposPath=QStringLiteral("/var/db/pkg/repos");
                    const QFileInfo reposInfo(reposPath);
                    const QString canonicalRepos=reposInfo.canonicalFilePath();
                    if(reposInfo.isDir() && !reposInfo.isSymLink() &&
                        canonicalRepos==reposPath) {
                        const QFileInfoList repositories=QDir(canonicalRepos).entryInfoList(
                            QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                        const QSet<QString> metadataNames={
                            QStringLiteral("files"),QStringLiteral("db"),
                            QStringLiteral("db-journal"),QStringLiteral("meta"),
                            QStringLiteral("lock")
                        };
                        for(const QFileInfo &repository:repositories) {
                            if(candidates.size()>=5000) break;
                            if(repository.isSymLink() || !repository.isDir()) continue;
                            const QString canonicalRepository=repository.canonicalFilePath();
                            if(canonicalRepository.isEmpty() ||
                                !canonicalRepository.startsWith(canonicalRepos+QDir::separator()))
                                continue;
                            const QFileInfoList entries=QDir(canonicalRepository).entryInfoList(
                                QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System,
                                QDir::Name);
                            for(const QFileInfo &entry:entries) {
                                if(candidates.size()>=5000) break;
                                if(!metadataNames.contains(entry.fileName()) ||
                                    entry.isSymLink() || (!entry.isFile() && !entry.isDir()))
                                    continue;
                                const QString canonicalEntry=entry.canonicalFilePath();
                                if(canonicalEntry.isEmpty() ||
                                    !canonicalEntry.startsWith(canonicalRepository+QDir::separator()))
                                    continue;
                                candidates.append({canonicalEntry,
                                    tr("Metadatos de repositorio (solo información)",
                                       "Repository metadata (information only)"),
                                    entry.lastModified(),QString()});
                            }
                        }
                    } else {
                        skipped<<tr("No se encontró una ruta segura de metadatos en /var/db/pkg/repos",
                                    "No safe repository metadata path found at /var/db/pkg/repos");
                    }
                }
                if(selected.contains("ports_work")) {
                    const QString portsPath=QStringLiteral("/usr/ports");
                    const QFileInfo portsInfo(portsPath);
                    const QString canonicalPorts=portsInfo.canonicalFilePath();
                    if(portsInfo.isDir() && !portsInfo.isSymLink() && !canonicalPorts.isEmpty()) {
                        const QString portsPrefix=canonicalPorts.endsWith(QDir::separator())?
                            canonicalPorts:canonicalPorts+QDir::separator();
                        const QFileInfoList categories=QDir(canonicalPorts).entryInfoList(
                            QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                        for(const QFileInfo &category:categories) {
                            if(category.isSymLink() || !category.isDir()) continue;
                            const QFileInfoList ports=QDir(category.absoluteFilePath()).entryInfoList(
                                QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                            for(const QFileInfo &port:ports) {
                                if(candidates.size()>=5000) break;
                                if(port.isSymLink() || !port.isDir()) continue;
                                const QString workPath=QDir(port.absoluteFilePath()).filePath(
                                    QStringLiteral("work"));
                                const QFileInfo workInfo(workPath);
                                const QString canonicalWork=workInfo.canonicalFilePath();
                                if(!workInfo.isDir() || workInfo.isSymLink() || canonicalWork.isEmpty() ||
                                    !canonicalWork.startsWith(portsPrefix)) continue;
                                candidates.append({canonicalWork,
                                    tr("Directorio work de Ports (solo inventario)",
                                       "Ports work directory (inventory only)"),
                                    workInfo.lastModified(),QString()});
                            }
                            if(candidates.size()>=5000) break;
                        }
                    } else {
                        skipped<<tr("No se encontró un árbol Ports seguro en /usr/ports",
                                    "No safe Ports tree found at /usr/ports");
                    }
                }
                if(selected.contains("logs_active")) {
                    // Read-only inventory of oversized active system logs.
                    // Rotated/compressed logs are handled by their own tasks.
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    const QString canonicalLogRoot=logRootInfo.canonicalFilePath();
                    if(!logRootInfo.isDir() || logRootInfo.isSymLink() ||
                        canonicalLogRoot!=logRoot) {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    } else {
                        QDirIterator logs(canonicalLogRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::Subdirectories);
                        const qint64 minimumLogSize=10LL*1024LL*1024LL;
                        while(logs.hasNext() && candidates.size()<5000) {
                            const QString path=logs.next();
                            const QFileInfo info=logs.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                info.size()<minimumLogSize) continue;
                            const QString name=info.fileName().toLower();
                            if(name.endsWith(QStringLiteral(".gz")) ||
                                name.endsWith(QStringLiteral(".bz2")) ||
                                name.endsWith(QStringLiteral(".xz")) ||
                                name.endsWith(QStringLiteral(".old")) ||
                                name.contains(QRegularExpression(QStringLiteral("\\.\\d+$"))))
                                continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalLogRoot+QDir::separator()))
                                continue;
                            candidates.append({canonical,
                                tr("Log activo grande (solo inventario, %1 bytes)",
                                   "Oversized active log (inventory only, %1 bytes)").arg(info.size()),
                                info.lastModified(),QString()});
                        }
                    }
                }
                if(selected.contains("logs_rotated_plain")) {
                    // Read-only inventory of uncompressed rotated log files.
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    const QString canonicalLogRoot=logRootInfo.canonicalFilePath();
                    if(!logRootInfo.isDir() || logRootInfo.isSymLink() ||
                        canonicalLogRoot!=logRoot) {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    } else {
                        QDirIterator logs(canonicalLogRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::Subdirectories);
                        const QRegularExpression rotatedName(
                            QStringLiteral("(\\.\\d+(?:\\.old)?|\\.old)$"),
                            QRegularExpression::CaseInsensitiveOption);
                        while(logs.hasNext() && candidates.size()<5000) {
                            const QString path=logs.next();
                            const QFileInfo info=logs.fileInfo();
                            if(info.isSymLink() || !info.isFile() ||
                                !rotatedName.match(info.fileName()).hasMatch()) continue;
                            const QString name=info.fileName().toLower();
                            if(name.endsWith(QStringLiteral(".gz")) ||
                                name.endsWith(QStringLiteral(".bz2")) ||
                                name.endsWith(QStringLiteral(".xz")) ||
                                name.endsWith(QStringLiteral(".zst"))) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalLogRoot+QDir::separator()))
                                continue;
                            candidates.append({canonical,
                                tr("Log rotado sin comprimir (solo inventario, %1 bytes)",
                                   "Uncompressed rotated log (inventory only, %1 bytes)").arg(info.size()),
                                info.lastModified(),QString()});
                        }
                    }
                }
                if(selected.contains("logs_pkg")) {
                    // Read-only inventory of actual pkg(8) events written by syslog.
                    // Do not classify generic "package" or PackageKit messages as pkg transactions.
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    const QString canonicalLogRoot=logRootInfo.canonicalFilePath();
                    if(!logRootInfo.isDir() || logRootInfo.isSymLink() ||
                        canonicalLogRoot!=logRoot) {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    } else {
                        const QString bzcat=QStandardPaths::findExecutable(
                            QStringLiteral("bzcat"),
                            {QStringLiteral("/usr/bin"),QStringLiteral("/usr/local/bin")});
                        const QRegularExpression pkgEvent(
                            QStringLiteral("\\bpkg\\[\\d+\\]:\\s*(.+)$"));
                        const QFileInfoList messageFiles=QDir(canonicalLogRoot).entryInfoList(
                            {QStringLiteral("messages*")},
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                        int pkgEvents=0;
                        for(const QFileInfo &logInfo:messageFiles) {
                            if(candidates.size()>=5000) break;
                            if(logInfo.isSymLink() || !logInfo.isFile()) continue;
                            const QString canonical=logInfo.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalLogRoot+QDir::separator()))
                                continue;
                            QStringList lines;
                            if(logInfo.fileName().endsWith(QStringLiteral(".bz2"),
                                                           Qt::CaseInsensitive)) {
                                if(bzcat.isEmpty() || logInfo.size()>32LL*1024LL*1024LL) {
                                    skipped<<tr("No se pudo leer el log comprimido: %1",
                                                "Could not read compressed log: %1").arg(logInfo.fileName());
                                    continue;
                                }
                                QProcess decoder;
                                decoder.start(bzcat,{canonical});
                                if(!decoder.waitForStarted(2000) ||
                                    !decoder.waitForFinished(15000) ||
                                    decoder.exitStatus()!=QProcess::NormalExit ||
                                    decoder.exitCode()!=0) {
                                    decoder.kill();
                                    decoder.waitForFinished(300);
                                    skipped<<tr("No se pudo descomprimir el log: %1",
                                                "Could not decompress log: %1").arg(logInfo.fileName());
                                    continue;
                                }
                                const QByteArray decoded=decoder.readAllStandardOutput();
                                if(decoded.size()>256LL*1024LL*1024LL) {
                                    skipped<<tr("Log demasiado grande para analizar: %1",
                                                "Log too large to analyse: %1").arg(logInfo.fileName());
                                    continue;
                                }
                                lines=QString::fromLocal8Bit(decoded).split(QLatin1Char('\n'));
                            } else {
                                QFile file(canonical);
                                if(!file.open(QIODevice::ReadOnly|QIODevice::Text)) {
                                    skipped<<tr("No se pudo leer el log: %1",
                                                "Could not read log: %1").arg(logInfo.fileName());
                                    continue;
                                }
                                while(!file.atEnd()) {
                                    lines.append(QString::fromLocal8Bit(file.readLine()));
                                }
                            }
                            int lineNumber=0;
                            for(const QString &line:lines) {
                                ++lineNumber;
                                const auto match=pkgEvent.match(line);
                                if(!match.hasMatch()) continue;
                                if(candidates.size()>=5000) break;
                                QString event=match.captured(1).trimmed();
                                if(event.isEmpty()) continue;
                                if(event.size()>220) event=event.left(217)+QStringLiteral("...");
                                candidates.append({canonical+
                                    QStringLiteral(" : línea %1").arg(lineNumber),
                                    tr("Evento pkg · %1","pkg event · %1").arg(event),
                                    logInfo.lastModified(),QString()});
                                ++pkgEvents;
                            }
                        }
                        if(pkgEvents==0)
                            skipped<<tr("No se encontraron eventos del proceso pkg en los logs messages",
                                        "No pkg process events were found in messages logs");
                        else if(candidates.size()>=5000)
                            skipped<<tr("Inventario limitado a 5.000 eventos",
                                        "Inventory limited to 5,000 events");
                    }
                }
                if(selected.contains("icons_fonts")) {
                    // Read-only inventory of generated icon-theme and system font caches.
                    // Theme cache files may be package-owned, so this task never marks them
                    // as removable candidates.
                    QSet<QString> scannedVisualCaches;
                    auto addVisualCache=[&](const QString &path,const QString &allowedRoot,
                                            const QString &description) {
                        if(candidates.size()>=5000) return;
                        const QFileInfo info(path);
                        if(info.isSymLink() || !info.isFile()) return;
                        const QString canonical=info.canonicalFilePath();
                        const QString canonicalRoot=QFileInfo(allowedRoot).canonicalFilePath();
                        if(canonical.isEmpty() || canonicalRoot.isEmpty() ||
                            !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                            scannedVisualCaches.contains(canonical)) return;
                        scannedVisualCaches.insert(canonical);
                        candidates.append({canonical,
                            description+tr(" (solo inventario, %1 bytes)",
                                            " (inventory only, %1 bytes)").arg(info.size()),
                            info.lastModified(),QString()});
                    };
                    const QStringList iconRoots={
                        QStringLiteral("/usr/local/share/icons"),
                        QStringLiteral("/usr/share/icons")
                    };
                    for(const QString &root:iconRoots) {
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink() ||
                            rootInfo.canonicalFilePath()!=root) continue;
                        QDirIterator iconCaches(root,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::Subdirectories);
                        while(iconCaches.hasNext() && candidates.size()<5000) {
                            const QString path=iconCaches.next();
                            if(QFileInfo(path).fileName()!=QStringLiteral("icon-theme.cache"))
                                continue;
                            addVisualCache(path,root,
                                tr("Caché generada de tema de iconos",
                                   "Generated icon theme cache"));
                        }
                    }
                    const QString fontCacheRoot=QStringLiteral("/var/cache/fontconfig");
                    const QFileInfo fontRootInfo(fontCacheRoot);
                    if(fontRootInfo.isDir() && !fontRootInfo.isSymLink() &&
                        fontRootInfo.canonicalFilePath()==fontCacheRoot) {
                        QDirIterator fontCaches(fontCacheRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::NoIteratorFlags);
                        while(fontCaches.hasNext() && candidates.size()<5000) {
                            const QString path=fontCaches.next();
                            const QFileInfo info(path);
                            if(info.isSymLink() || !info.isFile()) continue;
                            addVisualCache(path,fontCacheRoot,
                                tr("Caché de fuentes del sistema",
                                   "System font cache"));
                        }
                    }
                    if(scannedVisualCaches.isEmpty())
                        skipped<<tr("No se encontraron cachés de iconos o fuentes del sistema en las ubicaciones conocidas",
                                    "No icon or system font caches were found in known locations");
                }
                if(selected.contains("logs_security")) {
                    // Read-only inventory of dedicated authentication, BSM audit and PF logs.
                    // Do not sweep general messages/daemon logs here; they have separate tasks.
                    QSet<QString> scannedSecurityLogs;
                    auto addSecurityLog=[&](const QString &path,const QString &allowedRoot) {
                        if(candidates.size()>=5000) return;
                        const QFileInfo info(path);
                        if(info.isSymLink() || !info.isFile()) return;
                        const QString canonical=info.canonicalFilePath();
                        const QString canonicalRoot=QFileInfo(allowedRoot).canonicalFilePath();
                        if(canonical.isEmpty() || canonicalRoot.isEmpty() ||
                            !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                            scannedSecurityLogs.contains(canonical)) return;
                        scannedSecurityLogs.insert(canonical);
                        candidates.append({canonical,
                            tr("Registro de seguridad/autenticación/PF/BSM (solo inventario, %1 bytes)",
                               "Security/authentication/PF/BSM log (inventory only, %1 bytes)").arg(info.size()),
                            info.lastModified(),QString()});
                    };
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    if(logRootInfo.isDir() && !logRootInfo.isSymLink() &&
                        logRootInfo.canonicalFilePath()==logRoot) {
                        const QStringList dedicatedPatterns={
                            QStringLiteral("auth.log*"),
                            QStringLiteral("security*"),
                            QStringLiteral("pflog*"),
                            QStringLiteral("audit.log*")
                        };
                        for(const QString &pattern:dedicatedPatterns) {
                            const QFileInfoList entries=QDir(logRoot).entryInfoList(
                                {pattern},QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                            for(const QFileInfo &entry:entries)
                                addSecurityLog(entry.absoluteFilePath(),logRoot);
                        }
                    } else {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    }
                    const QString auditRoot=QStringLiteral("/var/audit");
                    const QFileInfo auditRootInfo(auditRoot);
                    if(auditRootInfo.isDir() && !auditRootInfo.isSymLink() &&
                        auditRootInfo.canonicalFilePath()==auditRoot) {
                        QDirIterator auditFiles(auditRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::NoIteratorFlags);
                        while(auditFiles.hasNext() && candidates.size()<5000) {
                            const QString path=auditFiles.next();
                            addSecurityLog(path,auditRoot);
                        }
                    }
                    if(scannedSecurityLogs.isEmpty())
                        skipped<<tr("No se encontraron archivos dedicados de autenticación, seguridad, PF o BSM en las ubicaciones conocidas",
                                    "No dedicated authentication, security, PF or BSM files were found in known locations");
                }
                if(selected.contains("logs_desktop")) {
                    // Read-only inventory of well-known X11/desktop-session log locations.
                    // Avoid guessing from arbitrary filenames or recursively scanning user data.
                    QSet<QString> scannedDesktopLogs;
                    auto addDesktopLog=[&](const QString &path,const QString &allowedRoot) {
                        if(candidates.size()>=5000) return;
                        const QFileInfo info(path);
                        if(info.isSymLink() || !info.isFile()) return;
                        const QString canonical=info.canonicalFilePath();
                        const QString canonicalRoot=QFileInfo(allowedRoot).canonicalFilePath();
                        if(canonical.isEmpty() || canonicalRoot.isEmpty() ||
                            !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                            scannedDesktopLogs.contains(canonical)) return;
                        scannedDesktopLogs.insert(canonical);
                        candidates.append({canonical,
                            tr("Registro de escritorio/sesión (solo inventario, %1 bytes)",
                               "Desktop/session log (inventory only, %1 bytes)").arg(info.size()),
                            info.lastModified(),QString()});
                    };
                    const QString systemLogRoot=QStringLiteral("/var/log");
                    const QFileInfo systemRootInfo(systemLogRoot);
                    if(systemRootInfo.isDir() && !systemRootInfo.isSymLink() &&
                        systemRootInfo.canonicalFilePath()==systemLogRoot) {
                        const QStringList systemPatterns={
                            QStringLiteral("Xorg.*.log*"),
                            QStringLiteral("sddm*.log*")
                        };
                        for(const QString &pattern:systemPatterns) {
                            const QFileInfoList entries=QDir(systemLogRoot).entryInfoList(
                                {pattern},QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                            for(const QFileInfo &entry:entries)
                                addDesktopLog(entry.absoluteFilePath(),systemLogRoot);
                        }
                        const QStringList displayManagerDirs={
                            QStringLiteral("lightdm"),QStringLiteral("gdm")
                        };
                        for(const QString &name:displayManagerDirs) {
                            const QString dirPath=QDir(systemLogRoot).filePath(name);
                            const QFileInfo dirInfo(dirPath);
                            if(!dirInfo.isDir() || dirInfo.isSymLink()) continue;
                            const QFileInfoList entries=QDir(dirPath).entryInfoList(
                                {QStringLiteral("*.log*")},
                                QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                            for(const QFileInfo &entry:entries)
                                addDesktopLog(entry.absoluteFilePath(),dirPath);
                        }
                    }
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(candidates.size()>=5000) break;
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        const QFileInfo homeInfo(home);
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !homeInfo.isDir() || homeInfo.isSymLink()) continue;
                        const QStringList directLogs={
                            QStringLiteral(".xsession-errors"),
                            QStringLiteral(".xsession-errors.old")
                        };
                        for(const QString &name:directLogs)
                            addDesktopLog(QDir(home).filePath(name),home);
                        const QString xorgDir=QDir(home).filePath(
                            QStringLiteral(".local/share/xorg"));
                        const QFileInfo xorgInfo(xorgDir);
                        if(xorgInfo.isDir() && !xorgInfo.isSymLink()) {
                            const QFileInfoList entries=QDir(xorgDir).entryInfoList(
                                {QStringLiteral("Xorg.*.log*")},
                                QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,QDir::Name);
                            for(const QFileInfo &entry:entries)
                                addDesktopLog(entry.absoluteFilePath(),xorgDir);
                        }
                    }
                    endpwent();
                    if(scannedDesktopLogs.isEmpty())
                        skipped<<tr("No se encontraron registros gráficos o de sesión en las ubicaciones conocidas",
                                    "No desktop or session logs were found in known locations");
                }
                if(selected.contains("logs_periodic")) {
                    // Read-only inventory of FreeBSD periodic report files.
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    const QString canonicalLogRoot=logRootInfo.canonicalFilePath();
                    if(!logRootInfo.isDir() || logRootInfo.isSymLink() ||
                        canonicalLogRoot!=logRoot) {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    } else {
                        const QRegularExpression periodicName(
                            QStringLiteral("^(daily|weekly|monthly)(?:\\.log)?(?:[._-].*)?$"),
                            QRegularExpression::CaseInsensitiveOption);
                        QDirIterator logs(canonicalLogRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::Subdirectories);
                        QSet<QString> scannedPeriodicFiles;
                        while(logs.hasNext() && candidates.size()<5000) {
                            const QString path=logs.next();
                            const QFileInfo info=logs.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalLogRoot+QDir::separator()))
                                continue;
                            const QString relative=QDir(canonicalLogRoot).relativeFilePath(canonical);
                            const QString lowerRelative=relative.toLower();
                            const bool inPeriodicDir=lowerRelative.startsWith(
                                QStringLiteral("periodic/"));
                            const bool namedPeriodic=periodicName.match(info.fileName()).hasMatch();
                            if((!inPeriodicDir && !namedPeriodic) ||
                                scannedPeriodicFiles.contains(canonical)) continue;
                            scannedPeriodicFiles.insert(canonical);
                            candidates.append({canonical,
                                tr("Informe de periodic (solo inventario, %1 bytes)",
                                   "Periodic report (inventory only, %1 bytes)").arg(info.size()),
                                info.lastModified(),QString()});
                        }
                    }
                }
                if(selected.contains("logs_removed_services")) {
                    // FreeBSD does not provide authoritative ownership metadata
                    // linking historical log files to the service that created them.
                    // Avoid guessing from filenames or current rc.d presence.
                    skipped<<tr("No se atribuyen logs a servicios desinstalados: FreeBSD no proporciona una relación fiable entre logs históricos y servicios de origen. No se propone ningún archivo para borrar.",
                                "Logs are not attributed to uninstalled services: FreeBSD provides no reliable mapping between historical logs and their originating services. No files are proposed for deletion.");
                }
                if(selected.contains("app_temp")) {
                    // FreeBSD applications do not share a standard, authoritative
                    // per-user temporary-file location. Avoid guessing inside data,
                    // cache, runtime or recovery directories already handled elsewhere.
                    skipped<<tr("No se propone una limpieza genérica de temporales de aplicaciones: no existe una ubicación común fiable en FreeBSD y las rutas específicas pueden contener datos activos. No se propone ningún archivo para borrar.",
                                "No generic application-temporary cleanup is proposed: FreeBSD has no reliable common location, and application-specific paths may contain active data. No files are proposed for deletion.");
                }
                if(selected.contains("unreferenced_files")) {
                    // There is no system-wide reference index on FreeBSD. File names,
                    // age, ownership or absence from package manifests cannot prove
                    // that arbitrary user/system files are unused.
                    skipped<<tr("No se clasifican archivos como no referenciados: FreeBSD no mantiene un índice global fiable de referencias. La antigüedad o ausencia en el inventario de paquetes no demuestra que un archivo sea prescindible. No se propone ningún archivo para borrar.",
                                "Files are not classified as unreferenced: FreeBSD has no reliable system-wide reference index. Age or absence from package manifests does not prove a file is disposable. No files are proposed for deletion.");
                }
                if(selected.contains("session_temp")) {
                    // Session runtime directories contain live sockets, locks and state.
                    // Do not infer stale session data or remove anything from them.
                    skipped<<tr("No se limpian temporales de sesión: los directorios de ejecución pueden contener sockets, bloqueos y estado activo. No se propone ningún archivo para borrar.",
                                "Session temporary files are not cleaned: runtime directories may contain active sockets, locks and state. No files are proposed for deletion.");
                }
                if(selected.contains("update_temp")) {
                    // FreeBSD update/package staging and rollback data is managed by
                    // the relevant updater; age alone cannot prove it is disposable.
                    // Keep this category informational until an authoritative cleanup
                    // interface can distinguish completed, unused transaction data.
                    skipped<<tr("No se eliminan temporales de actualización: los gestores pueden conservar archivos de transacción, recuperación o reversión. La antigüedad no demuestra que sean prescindibles y no se propone ningún archivo para borrar.",
                                "Update temporary files are not removed: package and system updaters may retain transaction, recovery or rollback data. Age does not prove it is disposable, and no files are proposed for deletion.");
                }
                if(selected.contains("logs_app_history")) {
                    // Read-only inventory of conventional per-application log folders.
                    struct LogUserHome { QString path; };
                    QList<LogUserHome> logHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !QFileInfo(home).isDir()) continue;
                        bool duplicate=false;
                        for(const LogUserHome &known:logHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) logHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedAppLogRoots;
                    const QStringList appDataRoots={
                        QStringLiteral(".local/share"),
                        QStringLiteral(".local/state"),
                        QStringLiteral(".config"),
                        QStringLiteral(".var/app")
                    };
                    const QStringList logDirectoryNames={
                        QStringLiteral("logs"),QStringLiteral("log"),QStringLiteral("Logs")
                    };
                    for(const LogUserHome &user:logHomes) {
                        for(const QString &relativeRoot:appDataRoots) {
                            const QString basePath=user.path+QStringLiteral("/") + relativeRoot;
                            const QFileInfo baseInfo(basePath);
                            if(!baseInfo.isDir() || baseInfo.isSymLink()) continue;
                            QDirIterator applications(basePath,
                                QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden,
                                QDirIterator::NoIteratorFlags);
                            while(applications.hasNext() && candidates.size()<5000) {
                                const QString appPath=applications.next();
                                const QFileInfo appInfo=applications.fileInfo();
                                if(appInfo.isSymLink() || !appInfo.isDir()) continue;
                                for(const QString &logName:logDirectoryNames) {
                                    QStringList possibleRoots;
                                    possibleRoots<<QDir(appPath).filePath(logName);
                                    if(relativeRoot==QStringLiteral(".var/app"))
                                        possibleRoots<<QDir(appPath).filePath(
                                            QStringLiteral("data/") + QFileInfo(appPath).fileName() +
                                            QStringLiteral("/") + logName);
                                    for(const QString &logPath:possibleRoots) {
                                        const QFileInfo logInfo(logPath);
                                        if(!logInfo.isDir() || logInfo.isSymLink()) continue;
                                        const QString canonical=logInfo.canonicalFilePath();
                                        const QString canonicalBase=baseInfo.canonicalFilePath();
                                        if(canonical.isEmpty() || canonicalBase.isEmpty() ||
                                            !canonical.startsWith(canonicalBase+QDir::separator()) ||
                                            scannedAppLogRoots.contains(canonical)) continue;
                                        scannedAppLogRoots.insert(canonical);
                                        addTree(canonical,
                                            tr("Historial de logs de aplicaciones (solo inventario)",
                                               "Application log history (inventory only)"),
                                            false,user.path);
                                    }
                                }
                            }
                        }
                    }
                }
                if(selected.contains("logs_compressed")) {
                    // Read-only inventory of compressed log files.
                    const QString logRoot=QStringLiteral("/var/log");
                    const QFileInfo logRootInfo(logRoot);
                    const QString canonicalLogRoot=logRootInfo.canonicalFilePath();
                    if(!logRootInfo.isDir() || logRootInfo.isSymLink() ||
                        canonicalLogRoot!=logRoot) {
                        skipped<<tr("No se encontró un directorio /var/log seguro",
                                    "No safe /var/log directory was found");
                    } else {
                        QDirIterator logs(canonicalLogRoot,
                            QDir::Files|QDir::NoDotAndDotDot|QDir::Hidden,
                            QDirIterator::Subdirectories);
                        while(logs.hasNext() && candidates.size()<5000) {
                            const QString path=logs.next();
                            const QFileInfo info=logs.fileInfo();
                            if(info.isSymLink() || !info.isFile()) continue;
                            const QString name=info.fileName().toLower();
                            const bool compressed=name.endsWith(QStringLiteral(".gz")) ||
                                name.endsWith(QStringLiteral(".bz2")) ||
                                name.endsWith(QStringLiteral(".xz")) ||
                                name.endsWith(QStringLiteral(".zst")) ||
                                name.endsWith(QStringLiteral(".lz4")) ||
                                name.endsWith(QStringLiteral(".lz")) ||
                                name.endsWith(QStringLiteral(".z"));
                            if(!compressed) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalLogRoot+QDir::separator()))
                                continue;
                            candidates.append({canonical,
                                tr("Log comprimido (solo inventario, %1 bytes)",
                                   "Compressed log (inventory only, %1 bytes)").arg(info.size()),
                                info.lastModified(),QString()});
                        }
                    }
                }
                if(selected.contains("ports_distfiles")) {
                    const QStringList distfileRoots={
                        QStringLiteral("/usr/ports/distfiles"),
                        QStringLiteral("/var/ports/distfiles")
                    };
                    QSet<QString> scannedDistfileRoots;
                    for(const QString &distfilesPath:distfileRoots) {
                        const QFileInfo distfilesInfo(distfilesPath);
                        const QString canonicalDistfiles=distfilesInfo.canonicalFilePath();
                        if(!distfilesInfo.isDir() || distfilesInfo.isSymLink() ||
                            canonicalDistfiles.isEmpty() || scannedDistfileRoots.contains(canonicalDistfiles))
                            continue;
                        scannedDistfileRoots.insert(canonicalDistfiles);
                        addTree(canonicalDistfiles,
                            tr("Distfile de Ports (solo inventario)","Ports distfile (inventory only)"),false);
                    }
                }
                if(selected.contains("browser_http")) {
                    struct BrowserProfileRoot {
                        const char *root;
                        const char *cacheBase;
                        bool firefox;
                    };
                    static const BrowserProfileRoot browserRoots[]={
                        {".mozilla/firefox",".cache/mozilla/firefox",true},
                        {".librewolf",".cache/librewolf",true},
                        {".config/chromium",".cache/chromium",false},
                        {".config/google-chrome",".cache/google-chrome",false}
                    };
                    struct UserHome { QString path; uid_t uid; };
                    QList<UserHome> userHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) ||
                            home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) ||
                            !QFileInfo(home).isDir()) continue;
                        bool duplicate=false;
                        for(const UserHome &known:userHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) userHomes.append({home,entry->pw_uid});
                    }
                    endpwent();
                    QSet<QString> scannedCacheRoots;
                    for(const UserHome &user:userHomes) {
                        for(const auto &browser:browserRoots) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.root);
                            if(!QFileInfo(profileRoot).isDir()) continue;
                            QList<QString> profiles;
                            if(browser.firefox) {
                                const QString iniPath=profileRoot+QStringLiteral("/profiles.ini");
                                if(!QFileInfo(iniPath).isFile()) continue;
                                QSettings ini(iniPath,QSettings::IniFormat);
                                for(const QString &group:ini.childGroups()) {
                                    if(!group.startsWith("Profile",Qt::CaseInsensitive)) continue;
                                    ini.beginGroup(group);
                                    const QString path=ini.value("Path").toString().trimmed();
                                    const bool relative=ini.value("IsRelative",1).toInt()!=0;
                                    ini.endGroup();
                                    if(path.isEmpty()) continue;
                                    const QString profile=relative?QDir(profileRoot).filePath(path):path;
                                    if(QFileInfo(profile).isDir()) profiles.append(QDir::cleanPath(profile));
                                }
                            } else {
                                QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                                if(!stateFile.open(QIODevice::ReadOnly)) continue;
                                QJsonParseError parseError;
                                const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                                if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                                const QJsonObject infoCache=doc.object().value("profile").toObject()
                                    .value("info_cache").toObject();
                                for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                    const QString profile=QDir(profileRoot).filePath(it.key());
                                    if(QFileInfo(profile).isDir()) profiles.append(QDir::cleanPath(profile));
                                }
                            }
                            for(const QString &profile:profiles) {
                                const QString profileName=QFileInfo(profile).fileName();
                                const QString cacheBase=user.path+QStringLiteral("/")+
                                    QString::fromLatin1(browser.cacheBase);
                                QStringList cacheRoots;
                                cacheRoots<<QDir(cacheBase).filePath(profileName+
                                    (browser.firefox?QStringLiteral("/cache2/entries"):
                                        QStringLiteral("/Cache")));
                                cacheRoots<<profile+(browser.firefox?
                                    QStringLiteral("/cache2/entries"):QStringLiteral("/Cache"));
                                for(const QString &cacheRoot:cacheRoots) {
                                    const QString canonical=QFileInfo(cacheRoot).canonicalFilePath();
                                    if(canonical.isEmpty() || scannedCacheRoots.contains(canonical)) continue;
                                    scannedCacheRoots.insert(canonical);
                                    addTree(canonical,tr("Caché HTTP del navegador","Browser HTTP cache"),false,user.path);
                                }
                            }
                        }
                    }
                }
                if(selected.contains("browser_images")) {
                    // Chromium-family browsers keep image objects in a distinct
                    // Image Cache directory. Firefox image entries share cache2
                    // with HTTP data, so they are already covered by browser_http.
                    static const struct ImageBrowserRoot {
                        const char *root;
                        const char *cacheBase;
                    } imageBrowsers[]={
                        {".config/chromium",".cache/chromium"},
                        {".config/google-chrome",".cache/google-chrome"}
                    };
                    struct ImageUserHome { QString path; };
                    QList<ImageUserHome> imageHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const ImageUserHome &known:imageHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) imageHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedImageRoots;
                    for(const ImageUserHome &user:imageHomes) {
                        for(const auto &browser:imageBrowsers) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.root);
                            const QFileInfo profileRootInfo(profileRoot);
                            if(!profileRootInfo.isDir() || profileRootInfo.isSymLink()) continue;
                            QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject infoCache=doc.object().value("profile").toObject()
                                .value("info_cache").toObject();
                            const QString canonicalProfileRoot=profileRootInfo.canonicalFilePath();
                            if(canonicalProfileRoot.isEmpty()) continue;
                            const QString cacheBase=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.cacheBase);
                            const QString canonicalCacheBase=QFileInfo(cacheBase).canonicalFilePath();
                            for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                const QString profileName=it.key();
                                if(profileName.isEmpty() || profileName==QStringLiteral(".") ||
                                    profileName==QStringLiteral("..") ||
                                    profileName.contains(QLatin1Char('/')) ||
                                    profileName.contains(QLatin1Char('\\'))) continue;
                                const QString profile=QDir(profileRoot).filePath(profileName);
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                if(canonicalProfile.isEmpty() ||
                                    !canonicalProfile.startsWith(canonicalProfileRoot+QDir::separator()))
                                    continue;
                                const QStringList imageRoots={
                                    QDir(profile).filePath(QStringLiteral("Image Cache")),
                                    QDir(cacheBase).filePath(profileName+QStringLiteral("/Image Cache"))
                                };
                                for(const QString &imageRoot:imageRoots) {
                                    const QFileInfo rootInfo(imageRoot);
                                    if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                                    const QString canonical=rootInfo.canonicalFilePath();
                                    const bool inProfile=!canonicalProfile.isEmpty() &&
                                        canonical.startsWith(canonicalProfile+QDir::separator());
                                    const bool inCache=!canonicalCacheBase.isEmpty() &&
                                        canonical.startsWith(canonicalCacheBase+QDir::separator());
                                    if(canonical.isEmpty() || (!inProfile && !inCache) ||
                                        scannedImageRoots.contains(canonical)) continue;
                                    scannedImageRoots.insert(canonical);
                                    addTree(canonical,
                                        tr("Caché de imágenes del navegador (solo inventario)",
                                           "Browser image cache (inventory only)"),
                                        false,user.path);
                                }
                            }
                        }
                    }
                    if(scannedImageRoots.isEmpty())
                        skipped<<tr("No se encontraron directorios Image Cache de Chromium o Chrome en los perfiles conocidos",
                                    "No Chromium or Chrome Image Cache directories were found in known profiles");
                }
                if(selected.contains("browser_media")) {
                    // Chromium-family browsers keep media cache separate from HTTP Cache.
                    // Firefox media objects live inside cache2/entries and are already
                    // represented by browser_http, so do not duplicate them here.
                    struct MediaBrowserRoot {
                        const char *root;
                        const char *cacheBase;
                    };
                    static const MediaBrowserRoot mediaBrowsers[]={
                        {".config/chromium",".cache/chromium"},
                        {".config/google-chrome",".cache/google-chrome"}
                    };
                    struct MediaUserHome { QString path; };
                    QList<MediaUserHome> mediaHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const MediaUserHome &known:mediaHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) mediaHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedMediaRoots;
                    for(const MediaUserHome &user:mediaHomes) {
                        for(const auto &browser:mediaBrowsers) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.root);
                            if(!QFileInfo(profileRoot).isDir() ||
                                QFileInfo(profileRoot).isSymLink()) continue;
                            QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject infoCache=doc.object().value("profile").toObject()
                                .value("info_cache").toObject();
                            for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                const QString profileName=it.key();
                                const QString profile=QDir(profileRoot).filePath(profileName);
                                if(!QFileInfo(profile).isDir() || QFileInfo(profile).isSymLink()) continue;
                                const QString cacheBase=user.path+QStringLiteral("/")+
                                    QString::fromLatin1(browser.cacheBase);
                                const QStringList mediaRoots={
                                    QDir(profile).filePath(QStringLiteral("Media Cache")),
                                    QDir(cacheBase).filePath(profileName+QStringLiteral("/Media Cache"))
                                };
                                for(const QString &mediaRoot:mediaRoots) {
                                    const QFileInfo rootInfo(mediaRoot);
                                    if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                                    const QString canonical=rootInfo.canonicalFilePath();
                                    const QString canonicalProfile=QFileInfo(profile).canonicalFilePath();
                                    const QString canonicalCacheBase=QFileInfo(cacheBase).canonicalFilePath();
                                    const bool inProfile=!canonicalProfile.isEmpty() &&
                                        canonical.startsWith(canonicalProfile+QDir::separator());
                                    const bool inCache=!canonicalCacheBase.isEmpty() &&
                                        canonical.startsWith(canonicalCacheBase+QDir::separator());
                                    if(canonical.isEmpty() || (!inProfile && !inCache) ||
                                        scannedMediaRoots.contains(canonical)) continue;
                                    scannedMediaRoots.insert(canonical);
                                    addTree(canonical,
                                        tr("Caché multimedia del navegador (solo inventario)",
                                           "Browser media cache (inventory only)"),
                                        false,user.path);
                                }
                            }
                        }
                    }
                    if(scannedMediaRoots.isEmpty())
                        skipped<<tr("No se encontraron directorios Media Cache de Chromium o Chrome en los perfiles conocidos",
                                    "No Chromium or Chrome Media Cache directories were found in known profiles");
                }
                if(selected.contains("browser_gpu")) {
                    // Chromium-family GPUCache is profile-generated data.
                    // Inventory only: do not infer that a cache file is safe to remove
                    // while the browser may be using it.
                    struct GpuBrowserRoot {
                        const char *root;
                        const char *cacheBase;
                    };
                    static const GpuBrowserRoot gpuBrowsers[]={
                        {".config/chromium",".cache/chromium"},
                        {".config/google-chrome",".cache/google-chrome"}
                    };
                    struct GpuUserHome { QString path; };
                    QList<GpuUserHome> gpuHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const GpuUserHome &known:gpuHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) gpuHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedGpuRoots;
                    for(const GpuUserHome &user:gpuHomes) {
                        for(const auto &browser:gpuBrowsers) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.root);
                            if(!QFileInfo(profileRoot).isDir() ||
                                QFileInfo(profileRoot).isSymLink()) continue;
                            QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject infoCache=doc.object().value("profile").toObject()
                                .value("info_cache").toObject();
                            const QString cacheBase=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.cacheBase);
                            const QString canonicalCacheBase=QFileInfo(cacheBase).canonicalFilePath();
                            for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                const QString profileName=it.key();
                                const QString profile=QDir(profileRoot).filePath(profileName);
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                const QStringList gpuRoots={
                                    QDir(profile).filePath(QStringLiteral("GPUCache")),
                                    QDir(cacheBase).filePath(profileName+QStringLiteral("/GPUCache"))
                                };
                                for(const QString &gpuRoot:gpuRoots) {
                                    const QFileInfo rootInfo(gpuRoot);
                                    if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                                    const QString canonical=rootInfo.canonicalFilePath();
                                    const bool inProfile=!canonicalProfile.isEmpty() &&
                                        canonical.startsWith(canonicalProfile+QDir::separator());
                                    const bool inCache=!canonicalCacheBase.isEmpty() &&
                                        canonical.startsWith(canonicalCacheBase+QDir::separator());
                                    if(canonical.isEmpty() || (!inProfile && !inCache) ||
                                        scannedGpuRoots.contains(canonical)) continue;
                                    scannedGpuRoots.insert(canonical);
                                    addTree(canonical,
                                        tr("Caché GPU del navegador (solo inventario)",
                                           "Browser GPU cache (inventory only)"),
                                        false,user.path);
                                }
                            }
                        }
                    }
                    if(scannedGpuRoots.isEmpty())
                        skipped<<tr("No se encontraron directorios GPUCache de Chromium o Chrome en los perfiles conocidos",
                                    "No Chromium or Chrome GPUCache directories were found in known profiles");
                }
                if(selected.contains("browser_code")) {
                    // Inventory compiled-code caches only; no profile files are modified.
                    struct CodeBrowserRoot {
                        const char *root;
                        const char *cacheBase;
                        bool firefox;
                    };
                    static const CodeBrowserRoot codeBrowsers[]={
                        {".mozilla/firefox",".cache/mozilla/firefox",true},
                        {".librewolf",".cache/librewolf",true},
                        {".config/chromium",".cache/chromium",false},
                        {".config/google-chrome",".cache/google-chrome",false}
                    };
                    struct CodeUserHome { QString path; };
                    QList<CodeUserHome> codeHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const CodeUserHome &known:codeHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) codeHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedCodeRoots;
                    for(const CodeUserHome &user:codeHomes) {
                        for(const auto &browser:codeBrowsers) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.root);
                            if(!QFileInfo(profileRoot).isDir() || QFileInfo(profileRoot).isSymLink()) continue;
                            QList<QString> profiles;
                            if(browser.firefox) {
                                const QString iniPath=profileRoot+QStringLiteral("/profiles.ini");
                                if(!QFileInfo(iniPath).isFile()) continue;
                                QSettings ini(iniPath,QSettings::IniFormat);
                                for(const QString &group:ini.childGroups()) {
                                    if(!group.startsWith(QStringLiteral("Profile"),Qt::CaseInsensitive)) continue;
                                    ini.beginGroup(group);
                                    const QString path=ini.value(QStringLiteral("Path")).toString().trimmed();
                                    const bool relative=ini.value(QStringLiteral("IsRelative"),1).toInt()!=0;
                                    ini.endGroup();
                                    if(path.isEmpty()) continue;
                                    const QString profile=relative?QDir(profileRoot).filePath(path):path;
                                    const QFileInfo profileInfo(profile);
                                    if(profileInfo.isDir() && !profileInfo.isSymLink())
                                        profiles.append(QDir::cleanPath(profile));
                                }
                            } else {
                                QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                                if(!stateFile.open(QIODevice::ReadOnly)) continue;
                                QJsonParseError parseError;
                                const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                                if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                                const QJsonObject infoCache=doc.object().value(QStringLiteral("profile")).toObject()
                                    .value(QStringLiteral("info_cache")).toObject();
                                for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                    const QString profile=QDir(profileRoot).filePath(it.key());
                                    const QFileInfo profileInfo(profile);
                                    if(profileInfo.isDir() && !profileInfo.isSymLink())
                                        profiles.append(QDir::cleanPath(profile));
                                }
                            }
                            const QString cacheBase=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browser.cacheBase);
                            const QString canonicalCacheBase=QFileInfo(cacheBase).canonicalFilePath();
                            for(const QString &profile:profiles) {
                                const QString profileName=QFileInfo(profile).fileName();
                                const QString canonicalProfile=QFileInfo(profile).canonicalFilePath();
                                const QStringList codeRoots=browser.firefox?
                                    QStringList{QDir(profile).filePath(QStringLiteral("startupCache"))}:
                                    QStringList{
                                        QDir(profile).filePath(QStringLiteral("Code Cache")),
                                        QDir(cacheBase).filePath(profileName+QStringLiteral("/Code Cache"))
                                    };
                                for(const QString &codeRoot:codeRoots) {
                                    const QFileInfo rootInfo(codeRoot);
                                    if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                                    const QString canonical=rootInfo.canonicalFilePath();
                                    const bool inProfile=!canonicalProfile.isEmpty() &&
                                        canonical.startsWith(canonicalProfile+QDir::separator());
                                    const bool inCache=!canonicalCacheBase.isEmpty() &&
                                        canonical.startsWith(canonicalCacheBase+QDir::separator());
                                    if(canonical.isEmpty() || (!inProfile && !inCache) ||
                                        scannedCodeRoots.contains(canonical)) continue;
                                    scannedCodeRoots.insert(canonical);
                                    addTree(canonical,
                                        tr("Caché de código del navegador (solo inventario)",
                                           "Browser code cache (inventory only)"),
                                        false,user.path);
                                }
                            }
                        }
                    }
                    if(scannedCodeRoots.isEmpty())
                        skipped<<tr("No se encontraron cachés de código en los perfiles conocidos",
                                    "No browser code caches were found in known profiles");
                }
                if(selected.contains("browser_service_worker")) {
                    // Chromium stores service-worker registrations and CacheStorage
                    // inside each profile's Service Worker directory. Inventory only.
                    static const char *serviceWorkerBrowsers[]={
                        ".config/chromium",".config/google-chrome"
                    };
                    struct ServiceWorkerHome { QString path; };
                    QList<ServiceWorkerHome> serviceWorkerHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const ServiceWorkerHome &known:serviceWorkerHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) serviceWorkerHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedServiceWorkerRoots;
                    for(const ServiceWorkerHome &user:serviceWorkerHomes) {
                        for(const char *browserRoot:serviceWorkerBrowsers) {
                            const QString profileRoot=user.path+QStringLiteral("/")+
                                QString::fromLatin1(browserRoot);
                            const QFileInfo profileRootInfo(profileRoot);
                            if(!profileRootInfo.isDir() || profileRootInfo.isSymLink()) continue;
                            QFile stateFile(profileRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject infoCache=doc.object().value(QStringLiteral("profile")).toObject()
                                .value(QStringLiteral("info_cache")).toObject();
                            for(auto it=infoCache.begin();it!=infoCache.end();++it) {
                                const QString profile=QDir(profileRoot).filePath(it.key());
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                const QString serviceWorkerRoot=QDir(profile).filePath(
                                    QStringLiteral("Service Worker"));
                                const QFileInfo serviceInfo(serviceWorkerRoot);
                                if(!serviceInfo.isDir() || serviceInfo.isSymLink()) continue;
                                const QString canonical=serviceInfo.canonicalFilePath();
                                if(canonical.isEmpty() || canonicalProfile.isEmpty() ||
                                    !canonical.startsWith(canonicalProfile+QDir::separator()) ||
                                    scannedServiceWorkerRoots.contains(canonical)) continue;
                                scannedServiceWorkerRoots.insert(canonical);
                                addTree(canonical,
                                    tr("Datos de Service Workers (solo inventario)",
                                       "Service Worker data (inventory only)"),
                                    false,user.path);
                            }
                        }
                    }
                    if(scannedServiceWorkerRoots.isEmpty())
                        skipped<<tr("No se encontraron directorios Service Worker de Chromium o Chrome en los perfiles conocidos",
                                    "No Chromium or Chrome Service Worker directories were found in known profiles");
                }
                if(selected.contains("browser_partial_downloads")) {
                    // Only well-known incomplete-download suffixes in conventional
                    // per-user download directories are inventoried. Normal downloads
                    // and custom locations are deliberately not inferred.
                    struct PartialDownloadHome { QString path; };
                    QList<PartialDownloadHome> partialHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const PartialDownloadHome &known:partialHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) partialHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedDownloadRoots;
                    const QStringList downloadNames={
                        QStringLiteral("Downloads"),QStringLiteral("Descargas"),
                        QStringLiteral("download"),QStringLiteral("downloads")
                    };
                    const QStringList partialSuffixes={
                        QStringLiteral(".crdownload"),QStringLiteral(".part"),
                        QStringLiteral(".download")
                    };
                    for(const PartialDownloadHome &user:partialHomes) {
                        QStringList roots;
                        for(const QString &name:downloadNames)
                            roots<<QDir(user.path).filePath(name);
                        const QString xdgConfig=user.path+QStringLiteral("/.config/user-dirs.dirs");
                        QFile xdgFile(xdgConfig);
                        if(xdgFile.open(QIODevice::ReadOnly|QIODevice::Text)) {
                            while(!xdgFile.atEnd()) {
                                const QString line=QString::fromUtf8(xdgFile.readLine()).trimmed();
                                if(!line.startsWith(QStringLiteral("XDG_DOWNLOAD_DIR="))) continue;
                                QString value=line.section(QLatin1Char('='),1).trimmed();
                                if(value.startsWith(QLatin1Char('"')) && value.endsWith(QLatin1Char('"')))
                                    value=value.mid(1,value.size()-2);
                                value.replace(QStringLiteral("$HOME"),user.path);
                                value.replace(QStringLiteral("${HOME}"),user.path);
                                if(value.startsWith(QLatin1Char('/'))) roots<<QDir::cleanPath(value);
                            }
                        }
                        for(const QString &root:roots) {
                            const QFileInfo rootInfo(root);
                            if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                            const QString canonicalRoot=rootInfo.canonicalFilePath();
                            if(canonicalRoot.isEmpty() || scannedDownloadRoots.contains(canonicalRoot)) continue;
                            scannedDownloadRoots.insert(canonicalRoot);
                            QDirIterator it(canonicalRoot,QDir::Files|QDir::Hidden|QDir::System|
                                QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
                            while(it.hasNext() && candidates.size()<5000) {
                                const QString path=it.next();
                                const QFileInfo info=it.fileInfo();
                                if(info.isSymLink() || !info.isFile()) continue;
                                bool partial=false;
                                for(const QString &suffix:partialSuffixes)
                                    if(info.fileName().endsWith(suffix,Qt::CaseInsensitive)) {
                                        partial=true; break;
                                    }
                                if(!partial) continue;
                                const QString canonical=info.canonicalFilePath();
                                if(canonical.isEmpty() ||
                                    !canonical.startsWith(canonicalRoot+QDir::separator())) continue;
                                candidates.append({canonical,
                                    tr("Descarga parcial del navegador (solo inventario)",
                                       "Browser partial download (inventory only)"),
                                    info.lastModified(),user.path});
                            }
                        }
                    }
                    if(candidates.isEmpty())
                        skipped<<tr("No se encontraron descargas parciales en los directorios de descarga convencionales",
                                    "No partial downloads were found in conventional download directories");
                }
                if(selected.contains("browser_cookies")) {
                    // Cookie databases can contain authentication/session material.
                    // Inventory file metadata only; never open, parse, copy or delete them.
                    struct CookieHome { QString path; };
                    QList<CookieHome> cookieHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const CookieHome &known:cookieHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) cookieHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedCookieFiles;
                    for(const CookieHome &user:cookieHomes) {
                        const QStringList chromiumRoots={
                            user.path+QStringLiteral("/.config/chromium"),
                            user.path+QStringLiteral("/.config/google-chrome")
                        };
                        for(const QString &browserRoot:chromiumRoots) {
                            const QFileInfo browserInfo(browserRoot);
                            if(!browserInfo.isDir() || browserInfo.isSymLink()) continue;
                            QFile stateFile(browserRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject profiles=doc.object().value(QStringLiteral("profile")).toObject()
                                .value(QStringLiteral("info_cache")).toObject();
                            for(auto it=profiles.begin();it!=profiles.end();++it) {
                                const QString profile=QDir(browserRoot).filePath(it.key());
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                const QStringList cookiePaths={
                                    profile+QStringLiteral("/Cookies"),
                                    profile+QStringLiteral("/Network/Cookies")
                                };
                                for(const QString &path:cookiePaths) {
                                    const QFileInfo info(path);
                                    if(!info.isFile() || info.isSymLink()) continue;
                                    const QString canonical=info.canonicalFilePath();
                                    if(canonical.isEmpty() || canonicalProfile.isEmpty() ||
                                        !canonical.startsWith(canonicalProfile+QDir::separator()) ||
                                        scannedCookieFiles.contains(canonical)) continue;
                                    scannedCookieFiles.insert(canonical);
                                    candidates.append({canonical,
                                        tr("Base de cookies del navegador (datos sensibles, solo inventario)",
                                           "Browser cookie database (sensitive data, inventory only)"),
                                        info.lastModified(),user.path});
                                }
                            }
                        }
                        const QStringList firefoxRoots={
                            user.path+QStringLiteral("/.mozilla/firefox"),
                            user.path+QStringLiteral("/.librewolf")
                        };
                        for(const QString &browserRoot:firefoxRoots) {
                            const QFileInfo rootInfo(browserRoot);
                            if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                            const QString canonicalRoot=rootInfo.canonicalFilePath();
                            QSettings profiles(browserRoot+QStringLiteral("/profiles.ini"),QSettings::IniFormat);
                            const QStringList groups=profiles.childGroups();
                            for(const QString &group:groups) {
                                if(!group.startsWith(QStringLiteral("Profile"))) continue;
                                profiles.beginGroup(group);
                                QString path=profiles.value(QStringLiteral("Path")).toString();
                                const bool relative=profiles.value(QStringLiteral("IsRelative"),1).toInt()!=0;
                                profiles.endGroup();
                                if(path.isEmpty()) continue;
                                path=relative?QDir(browserRoot).filePath(path):QDir::cleanPath(path);
                                const QFileInfo profileInfo(path);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                if(canonicalRoot.isEmpty() || canonicalProfile.isEmpty() ||
                                    !canonicalProfile.startsWith(canonicalRoot+QDir::separator())) continue;
                                const QString cookiePath=QDir(canonicalProfile).filePath(
                                    QStringLiteral("cookies.sqlite"));
                                const QFileInfo info(cookiePath);
                                if(!info.isFile() || info.isSymLink()) continue;
                                const QString canonical=info.canonicalFilePath();
                                if(canonical.isEmpty() ||
                                    !canonical.startsWith(canonicalProfile+QDir::separator()) ||
                                    scannedCookieFiles.contains(canonical)) continue;
                                scannedCookieFiles.insert(canonical);
                                candidates.append({canonical,
                                    tr("Base de cookies del navegador (datos sensibles, solo inventario)",
                                       "Browser cookie database (sensitive data, inventory only)"),
                                    info.lastModified(),user.path});
                            }
                        }
                    }
                    if(scannedCookieFiles.isEmpty())
                        skipped<<tr("No se encontraron bases de cookies en los perfiles conocidos",
                                    "No cookie databases were found in known browser profiles");
                }
                if(selected.contains("browser_sessions")) {
                    // Session files may contain open tabs, URLs and restore state.
                    // Inventory metadata only; never parse or remove their contents.
                    struct SessionHome { QString path; };
                    QList<SessionHome> sessionHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const SessionHome &known:sessionHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) sessionHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedSessionFiles;
                    auto addSessionFile=[&](const QString &path,const QString &profileRoot,
                                            const QString &home) {
                        const QFileInfo info(path);
                        if(!info.isFile() || info.isSymLink()) return;
                        const QString canonical=info.canonicalFilePath();
                        const QString canonicalProfile=QFileInfo(profileRoot).canonicalFilePath();
                        if(canonical.isEmpty() || canonicalProfile.isEmpty() ||
                            !canonical.startsWith(canonicalProfile+QDir::separator()) ||
                            scannedSessionFiles.contains(canonical)) return;
                        scannedSessionFiles.insert(canonical);
                        candidates.append({canonical,
                            tr("Archivo de sesión del navegador (datos sensibles, solo inventario)",
                               "Browser session file (sensitive data, inventory only)"),
                            info.lastModified(),home});
                    };
                    for(const SessionHome &user:sessionHomes) {
                        const QStringList chromiumRoots={
                            user.path+QStringLiteral("/.config/chromium"),
                            user.path+QStringLiteral("/.config/google-chrome")
                        };
                        for(const QString &browserRoot:chromiumRoots) {
                            const QFileInfo browserInfo(browserRoot);
                            if(!browserInfo.isDir() || browserInfo.isSymLink()) continue;
                            QFile stateFile(browserRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject profiles=doc.object().value(QStringLiteral("profile")).toObject()
                                .value(QStringLiteral("info_cache")).toObject();
                            for(auto it=profiles.begin();it!=profiles.end();++it) {
                                const QString profile=QDir(browserRoot).filePath(it.key());
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString sessions=QDir(profile).filePath(QStringLiteral("Sessions"));
                                const QFileInfo sessionsInfo(sessions);
                                if(!sessionsInfo.isDir() || sessionsInfo.isSymLink()) continue;
                                const QString canonicalSessions=sessionsInfo.canonicalFilePath();
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                if(canonicalSessions.isEmpty() || canonicalProfile.isEmpty() ||
                                    !canonicalSessions.startsWith(canonicalProfile+QDir::separator())) continue;
                                QDirIterator itFiles(canonicalSessions,QDir::Files|QDir::Hidden|
                                    QDir::System|QDir::NoDotAndDotDot,QDirIterator::NoIteratorFlags);
                                while(itFiles.hasNext()) {
                                    const QString path=itFiles.next();
                                    const QString name=QFileInfo(path).fileName();
                                    if(!name.startsWith(QStringLiteral("Session_")) &&
                                       !name.startsWith(QStringLiteral("Tabs_"))) continue;
                                    addSessionFile(path,profile,user.path);
                                    if(candidates.size()>=5000) break;
                                }
                            }
                        }
                        const QStringList firefoxRoots={
                            user.path+QStringLiteral("/.mozilla/firefox"),
                            user.path+QStringLiteral("/.librewolf")
                        };
                        for(const QString &browserRoot:firefoxRoots) {
                            const QFileInfo rootInfo(browserRoot);
                            if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                            const QString canonicalRoot=rootInfo.canonicalFilePath();
                            QSettings profiles(browserRoot+QStringLiteral("/profiles.ini"),QSettings::IniFormat);
                            for(const QString &group:profiles.childGroups()) {
                                if(!group.startsWith(QStringLiteral("Profile"))) continue;
                                profiles.beginGroup(group);
                                QString path=profiles.value(QStringLiteral("Path")).toString();
                                const bool relative=profiles.value(QStringLiteral("IsRelative"),1).toInt()!=0;
                                profiles.endGroup();
                                if(path.isEmpty()) continue;
                                path=relative?QDir(browserRoot).filePath(path):QDir::cleanPath(path);
                                const QFileInfo profileInfo(path);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                if(canonicalRoot.isEmpty() || canonicalProfile.isEmpty() ||
                                    !canonicalProfile.startsWith(canonicalRoot+QDir::separator())) continue;
                                const QStringList files={
                                    QStringLiteral("sessionstore.jsonlz4"),
                                    QStringLiteral("sessionstore-backups/recovery.jsonlz4"),
                                    QStringLiteral("sessionstore-backups/recovery.baklz4"),
                                    QStringLiteral("sessionstore-backups/previous.jsonlz4"),
                                    QStringLiteral("sessionstore-backups/upgrade.jsonlz4")
                                };
                                for(const QString &relative:files)
                                    addSessionFile(QDir(canonicalProfile).filePath(relative),
                                                   canonicalProfile,user.path);
                            }
                        }
                    }
                    if(scannedSessionFiles.isEmpty())
                        skipped<<tr("No se encontraron archivos de sesión en los perfiles conocidos",
                                    "No session files were found in known browser profiles");
                }
                if(selected.contains("browser_profile_data")) {
                    // Profile databases/settings may contain browsing and identity data.
                    // Inventory metadata only; cookies and session files are handled separately.
                    struct ProfileDataHome { QString path; };
                    QList<ProfileDataHome> profileHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const ProfileDataHome &known:profileHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) profileHomes.append({home});
                    }
                    endpwent();
                    QSet<QString> scannedProfileData;
                    auto addProfileData=[&](const QString &path,const QString &profileRoot,
                                            const QString &home,const QString &kind) {
                        const QFileInfo info(path);
                        if(!info.isFile() || info.isSymLink()) return;
                        const QString canonical=info.canonicalFilePath();
                        const QString canonicalProfile=QFileInfo(profileRoot).canonicalFilePath();
                        if(canonical.isEmpty() || canonicalProfile.isEmpty() ||
                            !canonical.startsWith(canonicalProfile+QDir::separator()) ||
                            scannedProfileData.contains(canonical)) return;
                        scannedProfileData.insert(canonical);
                        candidates.append({canonical,kind,info.lastModified(),home});
                    };
                    const QString chromiumKind=tr(
                        "Datos del perfil Chromium (pueden contener información personal, solo inventario)",
                        "Chromium profile data (may contain personal information, inventory only)");
                    const QString firefoxKind=tr(
                        "Datos del perfil Firefox (pueden contener información personal, solo inventario)",
                        "Firefox profile data (may contain personal information, inventory only)");
                    const QStringList chromiumFiles={
                        QStringLiteral("Preferences"),QStringLiteral("Secure Preferences"),
                        QStringLiteral("Bookmarks"),QStringLiteral("History"),
                        QStringLiteral("Web Data"),QStringLiteral("Favicons"),
                        QStringLiteral("Login Data"),QStringLiteral("Network Persistent State"),
                        QStringLiteral("TransportSecurity"),QStringLiteral("Visited Links"),
                        QStringLiteral("Top Sites"),QStringLiteral("Shortcuts"),
                        QStringLiteral("Extension State")
                    };
                    const QStringList firefoxFiles={
                        QStringLiteral("places.sqlite"),QStringLiteral("prefs.js"),
                        QStringLiteral("user.js"),QStringLiteral("permissions.sqlite"),
                        QStringLiteral("formhistory.sqlite"),QStringLiteral("extensions.json"),
                        QStringLiteral("content-prefs.sqlite"),QStringLiteral("search.json.mozlz4"),
                        QStringLiteral("key4.db"),QStringLiteral("logins.json")
                    };
                    for(const ProfileDataHome &user:profileHomes) {
                        const QStringList chromiumRoots={
                            user.path+QStringLiteral("/.config/chromium"),
                            user.path+QStringLiteral("/.config/google-chrome")
                        };
                        for(const QString &browserRoot:chromiumRoots) {
                            const QFileInfo browserInfo(browserRoot);
                            if(!browserInfo.isDir() || browserInfo.isSymLink()) continue;
                            QFile stateFile(browserRoot+QStringLiteral("/Local State"));
                            if(!stateFile.open(QIODevice::ReadOnly)) continue;
                            QJsonParseError parseError;
                            const QJsonDocument doc=QJsonDocument::fromJson(stateFile.readAll(),&parseError);
                            if(parseError.error!=QJsonParseError::NoError || !doc.isObject()) continue;
                            const QJsonObject profiles=doc.object().value(QStringLiteral("profile")).toObject()
                                .value(QStringLiteral("info_cache")).toObject();
                            for(auto it=profiles.begin();it!=profiles.end();++it) {
                                const QString profile=QDir(browserRoot).filePath(it.key());
                                const QFileInfo profileInfo(profile);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                for(const QString &name:chromiumFiles)
                                    addProfileData(QDir(profile).filePath(name),profile,user.path,chromiumKind);
                            }
                        }
                        const QStringList firefoxRoots={
                            user.path+QStringLiteral("/.mozilla/firefox"),
                            user.path+QStringLiteral("/.librewolf")
                        };
                        for(const QString &browserRoot:firefoxRoots) {
                            const QFileInfo rootInfo(browserRoot);
                            if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                            const QString canonicalRoot=rootInfo.canonicalFilePath();
                            QSettings profiles(browserRoot+QStringLiteral("/profiles.ini"),QSettings::IniFormat);
                            for(const QString &group:profiles.childGroups()) {
                                if(!group.startsWith(QStringLiteral("Profile"))) continue;
                                profiles.beginGroup(group);
                                QString path=profiles.value(QStringLiteral("Path")).toString();
                                const bool relative=profiles.value(QStringLiteral("IsRelative"),1).toInt()!=0;
                                profiles.endGroup();
                                if(path.isEmpty()) continue;
                                path=relative?QDir(browserRoot).filePath(path):QDir::cleanPath(path);
                                const QFileInfo profileInfo(path);
                                if(!profileInfo.isDir() || profileInfo.isSymLink()) continue;
                                const QString canonicalProfile=profileInfo.canonicalFilePath();
                                if(canonicalRoot.isEmpty() || canonicalProfile.isEmpty() ||
                                    !canonicalProfile.startsWith(canonicalRoot+QDir::separator())) continue;
                                for(const QString &name:firefoxFiles)
                                    addProfileData(QDir(canonicalProfile).filePath(name),
                                                   canonicalProfile,user.path,firefoxKind);
                            }
                        }
                    }
                    if(scannedProfileData.isEmpty())
                        skipped<<tr("No se encontraron archivos de datos adicionales en los perfiles conocidos",
                                    "No additional profile data files were found in known profiles");
                }
                if(selected.contains("zfs_old_snapshots")) {
                    // ZFS snapshots are immutable inventory records here.
                    // Never destroy snapshots or infer that age alone makes them disposable.
                    const QString zfsExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("zfs"),
                        {QStringLiteral("/sbin"),QStringLiteral("/usr/sbin"),
                         QStringLiteral("/bin"),QStringLiteral("/usr/bin")});
                    if(zfsExecutable.isEmpty()) {
                        skipped<<tr("No se encontró zfs; no se pudo consultar el inventario de snapshots",
                                    "zfs was not found; snapshot inventory could not be queried");
                    } else {
                        QProcess zfsList;
                        zfsList.start(zfsExecutable,{QStringLiteral("list"),QStringLiteral("-H"),
                            QStringLiteral("-p"),QStringLiteral("-t"),QStringLiteral("snapshot"),
                            QStringLiteral("-o"),QStringLiteral("name,creation,used,refer")});
                        if(zfsList.waitForStarted(2000) && zfsList.waitForFinished(10000) &&
                            zfsList.exitStatus()==QProcess::NormalExit && zfsList.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(zfsList.readAllStandardOutput());
                            const QStringList lines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                            int snapshotCount=0;
                            for(const QString &line:lines) {
                                const QStringList fields=line.split(QLatin1Char('\t'));
                                if(fields.size()<4 || candidates.size()>=5000) continue;
                                const QString snapshot=fields.at(0).trimmed();
                                bool creationOk=false;
                                const qint64 creation=fields.at(1).trimmed().toLongLong(&creationOk);
                                if(snapshot.isEmpty() || !snapshot.contains(QLatin1Char('@'))) continue;
                                const QString details=QStringLiteral("%1 | usado: %2 | referenciado: %3")
                                    .arg(snapshot,fields.at(2).trimmed(),fields.at(3).trimmed());
                                candidates.append({details,
                                    tr("Snapshot ZFS (solo inventario; no eliminable desde aquí)",
                                       "ZFS snapshot (inventory only; cannot be deleted here)"),
                                    creationOk?QDateTime::fromSecsSinceEpoch(creation):QDateTime(),QString()});
                                ++snapshotCount;
                            }
                            if(snapshotCount==0)
                                skipped<<tr("No se encontraron snapshots ZFS",
                                            "No ZFS snapshots were found");
                        } else {
                            zfsList.kill();
                            zfsList.waitForFinished(300);
                            const QString error=QString::fromLocal8Bit(zfsList.readAllStandardError()).trimmed();
                            skipped<<tr("No se pudo consultar zfs list -t snapshot: %1",
                                        "Could not query zfs list -t snapshot: %1")
                                .arg(error.isEmpty()?tr("error de ejecución","execution error"):error);
                        }
                    }
                }
                if(selected.contains("zfs_repeated_snapshots")) {
                    // Show snapshot series per dataset. Multiple snapshots are not
                    // considered duplicates or safe to remove; this is grouping only.
                    const QString zfsExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("zfs"),
                        {QStringLiteral("/sbin"),QStringLiteral("/usr/sbin"),
                         QStringLiteral("/bin"),QStringLiteral("/usr/bin")});
                    if(zfsExecutable.isEmpty()) {
                        skipped<<tr("No se encontró zfs; no se pudo agrupar el inventario de snapshots",
                                    "zfs was not found; snapshot inventory could not be grouped");
                    } else {
                        QProcess zfsList;
                        zfsList.start(zfsExecutable,{QStringLiteral("list"),QStringLiteral("-H"),
                            QStringLiteral("-p"),QStringLiteral("-t"),QStringLiteral("snapshot"),
                            QStringLiteral("-o"),QStringLiteral("name,creation")});
                        if(zfsList.waitForStarted(2000) && zfsList.waitForFinished(10000) &&
                            zfsList.exitStatus()==QProcess::NormalExit && zfsList.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(zfsList.readAllStandardOutput());
                            const QStringList lines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                            QHash<QString,QStringList> snapshotsByDataset;
                            QHash<QString,qint64> oldestByDataset;
                            QHash<QString,qint64> newestByDataset;
                            for(const QString &line:lines) {
                                const QStringList fields=line.split(QLatin1Char('\t'));
                                if(fields.size()<2) continue;
                                const QString snapshot=fields.at(0).trimmed();
                                const int at=snapshot.lastIndexOf(QLatin1Char('@'));
                                bool timeOk=false;
                                const qint64 created=fields.at(1).trimmed().toLongLong(&timeOk);
                                if(at<=0 || !timeOk) continue;
                                const QString dataset=snapshot.left(at);
                                snapshotsByDataset[dataset].append(snapshot);
                                if(!oldestByDataset.contains(dataset) || created<oldestByDataset.value(dataset))
                                    oldestByDataset[dataset]=created;
                                if(!newestByDataset.contains(dataset) || created>newestByDataset.value(dataset))
                                    newestByDataset[dataset]=created;
                            }
                            int seriesCount=0;
                            for(auto it=snapshotsByDataset.cbegin();it!=snapshotsByDataset.cend();++it) {
                                if(it.value().size()<2 || candidates.size()>=5000) continue;
                                const QString dataset=it.key();
                                const QString details=QStringLiteral("%1 | %2 snapshots")
                                    .arg(dataset).arg(it.value().size());
                                candidates.append({details,
                                    tr("Serie de snapshots del mismo dataset (solo información)",
                                       "Snapshot series for the same dataset (information only)"),
                                    QDateTime::fromSecsSinceEpoch(newestByDataset.value(dataset)),QString()});
                                ++seriesCount;
                            }
                            if(seriesCount==0)
                                skipped<<tr("No hay datasets con más de un snapshot",
                                            "No datasets with more than one snapshot were found");
                        } else {
                            zfsList.kill();
                            zfsList.waitForFinished(300);
                            const QString error=QString::fromLocal8Bit(zfsList.readAllStandardError()).trimmed();
                            skipped<<tr("No se pudo agrupar snapshots ZFS: %1",
                                        "Could not group ZFS snapshots: %1")
                                .arg(error.isEmpty()?tr("error de ejecución","execution error"):error);
                        }
                    }
                }
                if(selected.contains("backup_local_old")) {
                    // Inventory files in conventional backup directories only.
                    // Age is descriptive; no backup is inferred safe to remove.
                    QStringList backupRoots={
                        QStringLiteral("/var/backups"),
                        QStringLiteral("/backup"),
                        QStringLiteral("/backups")
                    };
                    struct BackupHome { QString path; };
                    QList<BackupHome> backupHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const BackupHome &known:backupHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) backupHomes.append({home});
                    }
                    endpwent();
                    for(const BackupHome &user:backupHomes) {
                        backupRoots<<user.path+QStringLiteral("/Backups")
                                   <<user.path+QStringLiteral("/backups")
                                   <<user.path+QStringLiteral("/.local/share/backups");
                    }
                    QSet<QString> scannedBackups;
                    int backupFiles=0;
                    for(const QString &root:backupRoots) {
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty()) continue;
                        QDirIterator itFiles(canonicalRoot,QDir::Files|QDir::Hidden|
                            QDir::System|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
                        while(itFiles.hasNext() && candidates.size()<5000) {
                            const QString path=itFiles.next();
                            const QFileInfo info(path);
                            if(!info.isFile() || info.isSymLink()) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                scannedBackups.contains(canonical)) continue;
                            scannedBackups.insert(canonical);
                            const QString kind=tr("Copia local (solo inventario; no eliminable)",
                                                   "Local backup (inventory only; not removable)");
                            candidates.append({canonical,kind,info.lastModified(),QString()});
                            ++backupFiles;
                        }
                        if(candidates.size()>=5000) break;
                    }
                    if(backupFiles==0)
                        skipped<<tr("No se encontraron archivos en directorios convencionales de copias locales",
                                    "No files were found in conventional local backup directories");
                }
                if(selected.contains("backup_incomplete")) {
                    // Only explicit incomplete markers are reported. A small or old
                    // backup is not sufficient evidence that it is incomplete.
                    QStringList backupRoots={
                        QStringLiteral("/var/backups"),
                        QStringLiteral("/backup"),
                        QStringLiteral("/backups")
                    };
                    struct IncompleteBackupHome { QString path; };
                    QList<IncompleteBackupHome> backupHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const IncompleteBackupHome &known:backupHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) backupHomes.append({home});
                    }
                    endpwent();
                    for(const IncompleteBackupHome &user:backupHomes) {
                        backupRoots<<user.path+QStringLiteral("/Backups")
                                   <<user.path+QStringLiteral("/backups")
                                   <<user.path+QStringLiteral("/.local/share/backups");
                    }
                    const QStringList incompleteSuffixes={
                        QStringLiteral(".partial"),QStringLiteral(".incomplete"),
                        QStringLiteral(".part"),QStringLiteral(".unfinished"),
                        QStringLiteral(".download")
                    };
                    const QStringList incompleteNameMarkers={
                        QStringLiteral("incomplete"),QStringLiteral("partial"),
                        QStringLiteral("unfinished")
                    };
                    const QStringList backupNameMarkers={
                        QStringLiteral("backup"),QStringLiteral("archive"),
                        QStringLiteral("snapshot"),QStringLiteral("dump")
                    };
                    QSet<QString> scannedIncomplete;
                    int incompleteCount=0;
                    for(const QString &root:backupRoots) {
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty()) continue;
                        QDirIterator itFiles(canonicalRoot,QDir::Files|QDir::Hidden|
                            QDir::System|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
                        while(itFiles.hasNext() && candidates.size()<5000) {
                            const QString path=itFiles.next();
                            const QFileInfo info(path);
                            if(!info.isFile() || info.isSymLink()) continue;
                            const QString name=info.fileName().toLower();
                            bool markedIncomplete=false;
                            for(const QString &suffix:incompleteSuffixes)
                                if(name.endsWith(suffix)) { markedIncomplete=true; break; }
                            if(!markedIncomplete) {
                                for(const QString &marker:incompleteNameMarkers)
                                    if(name.contains(marker)) { markedIncomplete=true; break; }
                            }
                            if(!markedIncomplete && (name.endsWith(QStringLiteral(".tmp")) ||
                                name.endsWith(QStringLiteral(".new")))) {
                                for(const QString &marker:backupNameMarkers)
                                    if(name.contains(marker)) { markedIncomplete=true; break; }
                            }
                            if(!markedIncomplete) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                scannedIncomplete.contains(canonical)) continue;
                            scannedIncomplete.insert(canonical);
                            candidates.append({canonical,
                                tr("Copia con marcador de incompleta (solo inventario)",
                                   "Backup with incomplete marker (inventory only)"),
                                info.lastModified(),QString()});
                            ++incompleteCount;
                        }
                        if(candidates.size()>=5000) break;
                    }
                    if(incompleteCount==0)
                        skipped<<tr("No se encontraron copias con marcadores explícitos de incompletas",
                                    "No backups with explicit incomplete markers were found");
                }
                if(selected.contains("backup_removed_apps")) {
                    // Match package archives in conventional backup folders against
                    // installed package origins. Only pkg's own archive metadata is trusted.
                    const QString pkgExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("pkg"),
                        {QStringLiteral("/usr/sbin"),QStringLiteral("/usr/local/sbin"),
                         QStringLiteral("/usr/bin"),QStringLiteral("/usr/local/bin")});
                    if(pkgExecutable.isEmpty()) {
                        skipped<<tr("No se encontró pkg; no se pudieron identificar paquetes en copias",
                                    "pkg was not found; package backups could not be identified");
                    } else {
                        QProcess installedQuery;
                        installedQuery.start(pkgExecutable,{QStringLiteral("query"),QStringLiteral("-a"),
                                                            QStringLiteral("%o")});
                        if(!installedQuery.waitForStarted(2000) ||
                            !installedQuery.waitForFinished(10000) ||
                            installedQuery.exitStatus()!=QProcess::NormalExit ||
                            installedQuery.exitCode()!=0) {
                            installedQuery.kill();
                            installedQuery.waitForFinished(300);
                            skipped<<tr("No se pudo consultar la lista de paquetes instalados",
                                        "Could not query installed package origins");
                        } else {
                            QSet<QString> installedOrigins;
                            const QString installedOutput=QString::fromLocal8Bit(installedQuery.readAllStandardOutput());
                            for(const QString &origin:installedOutput.split(QLatin1Char('\n'),Qt::SkipEmptyParts))
                                if(!origin.trimmed().isEmpty()) installedOrigins.insert(origin.trimmed());

                            QStringList backupRoots={
                                QStringLiteral("/var/backups"),
                                QStringLiteral("/backup"),
                                QStringLiteral("/backups")
                            };
                            struct RemovedAppBackupHome { QString path; };
                            QList<RemovedAppBackupHome> backupHomes;
                            setpwent();
                            while(struct passwd *entry=getpwent()) {
                                if(!entry->pw_dir || !*entry->pw_dir) continue;
                                const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                                if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                                    home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                                    continue;
                                bool duplicate=false;
                                for(const RemovedAppBackupHome &known:backupHomes)
                                    if(known.path==home) { duplicate=true; break; }
                                if(!duplicate) backupHomes.append({home});
                            }
                            endpwent();
                            for(const RemovedAppBackupHome &user:backupHomes)
                                backupRoots<<user.path+QStringLiteral("/Backups")
                                           <<user.path+QStringLiteral("/backups")
                                           <<user.path+QStringLiteral("/.local/share/backups");

                            QSet<QString> scannedRoots;
                            QSet<QString> reportedArchives;
                            int inspectedArchives=0;
                            int removedAppCount=0;
                            bool inspectionLimitReached=false;
                            for(const QString &root:backupRoots) {
                                const QFileInfo rootInfo(root);
                                if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                                const QString canonicalRoot=rootInfo.canonicalFilePath();
                                if(canonicalRoot.isEmpty() || scannedRoots.contains(canonicalRoot)) continue;
                                scannedRoots.insert(canonicalRoot);
                                QDirIterator archives(canonicalRoot,QDir::Files|QDir::Hidden|
                                    QDir::System|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
                                while(archives.hasNext() && candidates.size()<5000) {
                                    const QString path=archives.next();
                                    const QFileInfo info=archives.fileInfo();
                                    if(!info.isFile() || info.isSymLink() ||
                                        !info.fileName().toLower().endsWith(QStringLiteral(".pkg"))) continue;
                                    const QString canonical=info.canonicalFilePath();
                                    if(canonical.isEmpty() ||
                                        !canonical.startsWith(canonicalRoot+QDir::separator()) ||
                                        reportedArchives.contains(canonical)) continue;
                                    reportedArchives.insert(canonical);
                                    if(inspectedArchives>=200) { inspectionLimitReached=true; break; }
                                    ++inspectedArchives;
                                    QProcess archiveQuery;
                                    archiveQuery.start(pkgExecutable,{QStringLiteral("query"),QStringLiteral("-F"),
                                        canonical,QStringLiteral("%n|%v|%o")});
                                    if(!archiveQuery.waitForStarted(2000) ||
                                        !archiveQuery.waitForFinished(5000) ||
                                        archiveQuery.exitStatus()!=QProcess::NormalExit ||
                                        archiveQuery.exitCode()!=0) {
                                        archiveQuery.kill();
                                        archiveQuery.waitForFinished(300);
                                        continue;
                                    }
                                    const QString metadata=QString::fromLocal8Bit(archiveQuery.readAllStandardOutput()).trimmed();
                                    const QStringList fields=metadata.split(QLatin1Char('|'));
                                    if(fields.size()!=3 || fields.at(2).trimmed().isEmpty()) continue;
                                    const QString origin=fields.at(2).trimmed();
                                    if(installedOrigins.contains(origin)) continue;
                                    const QString details=QStringLiteral("%1 | %2 | %3 | %4")
                                        .arg(fields.at(0).trimmed(),fields.at(1).trimmed(),origin,canonical);
                                    candidates.append({details,
                                        tr("Paquete de copia cuyo origen no está instalado (solo inventario; no eliminable)",
                                           "Backup package whose origin is not installed (inventory only; not removable)"),
                                        info.lastModified(),QString()});
                                    ++removedAppCount;
                                }
                                if(inspectionLimitReached || candidates.size()>=5000) break;
                            }
                            if(removedAppCount==0)
                                skipped<<tr("No se encontraron archivos .pkg de copias cuyo origen no esté instalado",
                                            "No backup .pkg archives with an origin absent from installed packages were found");
                            if(inspectionLimitReached)
                                skipped<<tr("Se alcanzó el límite de 200 archivos .pkg inspeccionados",
                                            "The limit of 200 inspected .pkg archives was reached");
                        }
                    }
                }
                if(selected.contains("old_iso") || selected.contains("install_images")) {
                    // Read-only image inventory. Installer media is classified separately
                    // by explicit filename markers to avoid duplicate rows when both tasks run.
                    QStringList imageRoots={
                        QStringLiteral("/var/cache"),
                        QStringLiteral("/usr/local/share/iso"),
                        QStringLiteral("/usr/local/share/images")
                    };
                    struct ImageUserHome { QString path; };
                    QList<ImageUserHome> imageHomes;
                    setpwent();
                    while(struct passwd *entry=getpwent()) {
                        if(!entry->pw_dir || !*entry->pw_dir) continue;
                        const QString home=QDir::cleanPath(QString::fromLocal8Bit(entry->pw_dir));
                        if(!home.startsWith(QStringLiteral("/")) || home==QStringLiteral("/") ||
                            home.startsWith(QStringLiteral("/nonexistent")) || !QFileInfo(home).isDir())
                            continue;
                        bool duplicate=false;
                        for(const ImageUserHome &known:imageHomes)
                            if(known.path==home) { duplicate=true; break; }
                        if(!duplicate) imageHomes.append({home});
                    }
                    endpwent();
                    for(const ImageUserHome &user:imageHomes) {
                        imageRoots<<user.path+QStringLiteral("/Downloads")
                                  <<user.path+QStringLiteral("/Descargas")
                                  <<user.path+QStringLiteral("/Desktop")
                                  <<user.path+QStringLiteral("/Escritorio");
                    }
                    QSet<QString> scannedImageRoots;
                    int imageCount=0;
                    const QStringList imageSuffixes={
                        QStringLiteral(".iso"),QStringLiteral(".img"),
                        QStringLiteral(".memstick"),QStringLiteral(".dvd"),
                        QStringLiteral(".iso.xz"),QStringLiteral(".img.xz"),
                        QStringLiteral(".iso.gz"),QStringLiteral(".img.gz")
                    };
                    for(const QString &root:imageRoots) {
                        const QFileInfo rootInfo(root);
                        if(!rootInfo.isDir() || rootInfo.isSymLink()) continue;
                        const QString canonicalRoot=rootInfo.canonicalFilePath();
                        if(canonicalRoot.isEmpty() || scannedImageRoots.contains(canonicalRoot)) continue;
                        scannedImageRoots.insert(canonicalRoot);
                        QDirIterator images(canonicalRoot,QDir::Files|QDir::Hidden|
                            QDir::System|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
                        while(images.hasNext() && candidates.size()<5000) {
                            const QString path=images.next();
                            const QFileInfo info=images.fileInfo();
                            if(!info.isFile() || info.isSymLink()) continue;
                            const QString name=info.fileName().toLower();
                            bool isImage=false;
                            for(const QString &suffix:imageSuffixes)
                                if(name.endsWith(suffix)) { isImage=true; break; }
                            if(!isImage) continue;
                            const QStringList installerMarkers={
                                QStringLiteral("freebsd"),QStringLiteral("installer"),
                                QStringLiteral("install"),QStringLiteral("memstick"),
                                QStringLiteral("bootonly"),QStringLiteral("disc1"),
                                QStringLiteral("dvd"),QStringLiteral("rescue")
                            };
                            bool installerImage=false;
                            for(const QString &marker:installerMarkers)
                                if(name.contains(marker)) { installerImage=true; break; }
                            if(selected.contains("install_images") && !installerImage) continue;
                            if(selected.contains("old_iso") && !selected.contains("install_images") &&
                                installerImage) continue;
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() ||
                                !canonical.startsWith(canonicalRoot+QDir::separator())) continue;
                            const QString kind=installerImage?
                                tr("Medio de instalación (solo inventario; no eliminable)",
                                   "Installation media (inventory only; not removable)"):
                                tr("Imagen ISO antigua (solo inventario; no eliminable)",
                                   "Old ISO image (inventory only; not removable)");
                            candidates.append({canonical,kind,info.lastModified(),QString()});
                            ++imageCount;
                        }
                        if(candidates.size()>=5000) break;
                    }
                    if(imageCount==0)
                        skipped<<(selected.contains("install_images")?
                            tr("No se encontraron medios de instalación reconocibles en las ubicaciones conocidas",
                               "No recognizable installation media were found in known locations"):
                            tr("No se encontraron imágenes ISO no clasificadas como medios de instalación",
                               "No ISO images outside the installation-media category were found"));
                }
                if(selected.contains("boot_environments")) {
                    // Read-only FreeBSD boot environment inventory.
                    // Never activate, mount, rename or destroy an environment here.
                    const QString bectlExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("bectl"),
                        {QStringLiteral("/sbin"),QStringLiteral("/usr/sbin"),
                         QStringLiteral("/bin"),QStringLiteral("/usr/bin")});
                    if(bectlExecutable.isEmpty()) {
                        skipped<<tr("No se encontró bectl; no se pudo consultar el inventario de entornos de arranque",
                                    "bectl was not found; boot environment inventory could not be queried");
                    } else {
                        QProcess beList;
                        beList.start(bectlExecutable,{QStringLiteral("list"),QStringLiteral("-H")});
                        if(beList.waitForStarted(2000) && beList.waitForFinished(10000) &&
                            beList.exitStatus()==QProcess::NormalExit && beList.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(beList.readAllStandardOutput());
                            const QStringList lines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                            int environmentCount=0;
                            for(const QString &line:lines) {
                                const QString details=line.trimmed();
                                if(details.isEmpty() || candidates.size()>=5000) continue;
                                candidates.append({details,
                                    tr("Entorno de arranque FreeBSD (solo inventario; no eliminable)",
                                       "FreeBSD boot environment (inventory only; not removable)"),
                                    QDateTime(),QString()});
                                ++environmentCount;
                            }
                            if(environmentCount==0)
                                skipped<<tr("bectl no encontró entornos de arranque",
                                            "bectl did not find any boot environments");
                        } else {
                            beList.kill();
                            beList.waitForFinished(300);
                            const QString error=QString::fromLocal8Bit(beList.readAllStandardError()).trimmed();
                            skipped<<tr("No se pudo consultar bectl list: %1",
                                        "Could not query bectl list: %1")
                                .arg(error.isEmpty()?tr("error de ejecución","execution error"):error);
                        }
                    }
                }
                if(selected.contains("var_tmp"))
                    addTree(QStringLiteral("/var/tmp"),tr("Temporal persistente","Persistent temporary"),false);
                if(selected.contains("recovery_files")) {
                    QDir recoveryRoot(QStringLiteral("/var/tmp"));
                    const QFileInfoList entries=recoveryRoot.entryInfoList(
                        QDir::Dirs|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System,QDir::Name);
                    for(const QFileInfo &entry:entries) {
                        const QString name=entry.fileName().toLower();
                        if(entry.isSymLink() || !entry.isDir() ||
                            (!name.contains(QStringLiteral("recover")) &&
                             !name.contains(QStringLiteral("recovery")))) continue;
                        const QString canonicalDir=entry.canonicalFilePath();
                        if(canonicalDir.isEmpty()) continue;
                        // Show the recovery directory itself as informational
                        // inventory. It is deliberately not selectable for deletion.
                        if(candidates.size()<5000)
                            candidates.append({canonicalDir,
                                tr("Directorio de recuperación (solo información)",
                                   "Recovery directory (information only)"),entry.lastModified(),QString()});
                        QDirIterator files(canonicalDir,QDir::Files|QDir::NoDotAndDotDot|
                            QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
                        while(files.hasNext() && candidates.size()<5000) {
                            const QFileInfo fileInfo=files.nextFileInfo();
                            if(fileInfo.isSymLink() || !fileInfo.isFile()) continue;
                            const QString canonicalFile=fileInfo.canonicalFilePath();
                            if(canonicalFile.isEmpty() ||
                                !canonicalFile.startsWith(canonicalDir+QDir::separator())) continue;
                            struct stat recoverySnapshot;
                            const QByteArray recoveryNativePath=QFile::encodeName(fileInfo.absoluteFilePath());
                            if(lstat(recoveryNativePath.constData(),&recoverySnapshot)!=0 ||
                                !S_ISREG(recoverySnapshot.st_mode) || S_ISLNK(recoverySnapshot.st_mode))
                                continue;
                            Candidate recoveryCandidate;
                            recoveryCandidate.path=fileInfo.absoluteFilePath();
                            recoveryCandidate.kind=tr("Archivo de recuperación","Recovery file");
                            recoveryCandidate.modified=fileInfo.lastModified();
                            recoveryCandidate.device=static_cast<quint64>(recoverySnapshot.st_dev);
                            recoveryCandidate.inode=static_cast<quint64>(recoverySnapshot.st_ino);
                            recoveryCandidate.size=static_cast<quint64>(recoverySnapshot.st_size);
                            recoveryCandidate.ownerUid=static_cast<quint64>(recoverySnapshot.st_uid);
                            recoveryCandidate.mtimeSec=static_cast<qint64>(recoverySnapshot.st_mtim.tv_sec);
                            recoveryCandidate.mtimeNsec=static_cast<qint64>(recoverySnapshot.st_mtim.tv_nsec);
                            recoveryCandidate.ctimeSec=static_cast<qint64>(recoverySnapshot.st_ctim.tv_sec);
                            recoveryCandidate.ctimeNsec=static_cast<qint64>(recoverySnapshot.st_ctim.tv_nsec);
                            recoveryCandidate.identityValid=true;
                            candidates.append(recoveryCandidate);
                        }
                    }
                }

                if(selected.contains("pkg_old_installed")) {
                    // Inventory installed packages that pkg cannot associate with a
                    // configured repository. This is diagnostic only: local/custom
                    // packages are not assumed to be obsolete or removable.
                    const QString pkgExecutable=QStandardPaths::findExecutable(
                        QStringLiteral("pkg"),
                        {QStringLiteral("/usr/sbin"),QStringLiteral("/usr/local/sbin"),
                         QStringLiteral("/usr/bin"),QStringLiteral("/usr/local/bin")});
                    if(!pkgExecutable.isEmpty()) {
                        QProcess pkgQuery;
                        pkgQuery.start(pkgExecutable,{QStringLiteral("query"),
                            QStringLiteral("%n\\t%v\\t%o\\t%R\\t%q")});
                        if(pkgQuery.waitForStarted(2000) && pkgQuery.waitForFinished(7000) &&
                            pkgQuery.exitStatus()==QProcess::NormalExit && pkgQuery.exitCode()==0) {
                            const QString output=QString::fromLocal8Bit(pkgQuery.readAllStandardOutput());
                            int foundLocalPackages=0;
                            const QStringList packageLines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                            for(const QString &line:packageLines) {
                                const QStringList fields=line.split(QLatin1Char('\t'));
                                if(fields.size()<5 || fields.at(3).trimmed()!=QStringLiteral("unknown-repository"))
                                    continue;
                                if(candidates.size()>=5000) break;
                                const QString packageName=fields.at(0).trimmed();
                                const QString version=fields.at(1).trimmed();
                                const QString origin=fields.at(2).trimmed();
                                const QString architecture=fields.at(4).trimmed();
                                if(packageName.isEmpty()) continue;
                                const QString description=QStringLiteral("%1 | %2 | %3 | %4")
                                    .arg(packageName,version,origin,architecture);
                                candidates.append({description,
                                    tr("Paquete instalado sin repositorio (solo información)",
                                       "Installed package without repository (information only)"),
                                    QDateTime(),QString()});
                                ++foundLocalPackages;
                            }
                            if(foundLocalPackages==0)
                                skipped<<tr("No se encontraron paquetes instalados sin repositorio",
                                            "No installed packages without a repository were found");
                        } else {
                            pkgQuery.kill();
                            pkgQuery.waitForFinished(300);
                            skipped<<tr("No se pudo consultar el inventario de paquetes instalados",
                                        "Could not query the installed package inventory");
                        }
                    } else {
                        skipped<<tr("No se encontró el ejecutable pkg",
                                    "The pkg executable was not found");
                    }
                }

                auto *dialog=new QDialog(this);
                dialog->setWindowTitle(tr("Resultado del análisis de limpieza","Cleanup scan results"));
                dialog->resize(900,520);
                auto *box=new QVBoxLayout(dialog);
                auto *summary=label(tr("Elementos encontrados: %1. El análisis no ha eliminado ni modificado ningún archivo.",
                    "Items found: %1. The scan has not deleted or modified any files.").arg(candidates.size()),
                    "font-weight:800;");
                box->addWidget(summary);
                auto *filterRow=new QHBoxLayout;
                filterRow->addWidget(label(tr("Mostrar por fecha de modificación:","Filter by modification date:"),
                    "font-size:10px;font-weight:700;color:#475569;"));
                auto *dateFilter=new QComboBox(dialog);
                dateFilter->addItem(tr("Todo","All"),"all");
                dateFilter->addItem(tr("Última hora","Last hour"),"hour");
                dateFilter->addItem(tr("Últimas 24 horas","Last 24 hours"),"24h");
                dateFilter->addItem(tr("Hoy","Today"),"today");
                dateFilter->addItem(tr("Últimos 7 días","Last 7 days"),"7d");
                dateFilter->addItem(tr("Últimos 30 días","Last 30 days"),"30d");
                dateFilter->addItem(tr("Últimos 90 días","Last 90 days"),"90d");
                dateFilter->addItem(tr("Último año","Last year"),"year");
                dateFilter->addItem(tr("Intervalo personalizado","Custom range"),"custom");
                filterRow->addWidget(dateFilter,1);
                auto *customStart=new QDateEdit(QDate::currentDate().addDays(-7),dialog);
                auto *customEnd=new QDateEdit(QDate::currentDate(),dialog);
                customStart->setCalendarPopup(true);
                customEnd->setCalendarPopup(true);
                customStart->setDisplayFormat("yyyy-MM-dd");
                customEnd->setDisplayFormat("yyyy-MM-dd");
                customStart->setToolTip(tr("Fecha inicial","Start date"));
                customEnd->setToolTip(tr("Fecha final","End date"));
                customStart->setVisible(false);
                customEnd->setVisible(false);
                filterRow->addWidget(customStart);
                filterRow->addWidget(customEnd);
                box->addLayout(filterRow);
                auto *table=new QTableWidget(dialog);
                table->setColumnCount(4);
                table->setHorizontalHeaderLabels({tr("Seleccionar","Select"),tr("Ruta","Path"),tr("Tipo","Type"),tr("Última modificación","Last modified")});
                table->horizontalHeader()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
                table->horizontalHeader()->setSectionResizeMode(1,QHeaderView::Stretch);
                table->horizontalHeader()->setSectionResizeMode(2,QHeaderView::ResizeToContents);
                table->horizontalHeader()->setSectionResizeMode(3,QHeaderView::ResizeToContents);
                table->setRowCount(candidates.size());
                for(int row=0;row<candidates.size();++row) {
                    const Candidate &candidate=candidates.at(row);
                    auto *selection=new QTableWidgetItem;
                    const bool selectable=candidate.kind==QStringLiteral("Regenerable thumbnails") ||
                        candidate.kind==QStringLiteral("Miniaturas regenerables") ||
                        candidate.kind==QStringLiteral("Temporary") ||
                        candidate.kind==QStringLiteral("Temporal") ||
                        candidate.kind==QStringLiteral("Recovery file") ||
                        candidate.kind==QStringLiteral("Archivo de recuperación") ||
                        candidate.kind==QStringLiteral("Empty directory") ||
                        candidate.kind==QStringLiteral("Directorio vacío") ||
                        candidate.kind==QStringLiteral("Browser HTTP cache") ||
                        candidate.kind==QStringLiteral("Caché HTTP del navegador") ||
                        candidate.kind==QStringLiteral("Application cache") ||
                        candidate.kind==QStringLiteral("Caché de aplicación") ||
                        candidate.kind==QStringLiteral("Build cache") ||
                        candidate.kind==QStringLiteral("Caché de compilación");
                    selection->setFlags(selectable ?
                        (Qt::ItemIsEnabled|Qt::ItemIsSelectable|Qt::ItemIsUserCheckable) : Qt::NoItemFlags);
                    const bool automaticSafeCandidate=state->currentMode=="automatic" &&
                        (candidate.kind==QStringLiteral("Regenerable thumbnails") ||
                         candidate.kind==QStringLiteral("Miniaturas regenerables") ||
                         candidate.kind==QStringLiteral("Temporary") ||
                         candidate.kind==QStringLiteral("Temporal") ||
                         candidate.kind==QStringLiteral("Empty directory") ||
                         candidate.kind==QStringLiteral("Directorio vacío"));
                    selection->setCheckState(automaticSafeCandidate?Qt::Checked:Qt::Unchecked);
                    table->setItem(row,0,selection);
                    table->setItem(row,1,new QTableWidgetItem(candidate.path));
                    table->setItem(row,2,new QTableWidgetItem(candidate.kind));
                    auto *modified=new QTableWidgetItem(candidate.modified.toString("yyyy-MM-dd HH:mm:ss"));
                    modified->setData(Qt::UserRole,candidate.modified.toSecsSinceEpoch());
                    table->setItem(row,3,modified);
                }
                const auto applyDateFilter=[dateFilter,customStart,customEnd,table]() {
                    const QString mode=dateFilter->currentData().toString();
                    const QDateTime now=QDateTime::currentDateTime();
                    QDateTime cutoff;
                    if(mode=="hour") cutoff=now.addSecs(-3600);
                    else if(mode=="24h") cutoff=now.addDays(-1);
                    else if(mode=="today") cutoff=QDateTime(now.date(),QTime(0,0),now.timeZone());
                    else if(mode=="7d") cutoff=now.addDays(-7);
                    else if(mode=="30d") cutoff=now.addDays(-30);
                    else if(mode=="90d") cutoff=now.addDays(-90);
                    else if(mode=="year") cutoff=now.addYears(-1);
                    const bool custom=mode=="custom";
                    customStart->setVisible(custom);
                    customEnd->setVisible(custom);
                    const QDateTime rangeStart(customStart->date(),QTime(0,0),now.timeZone());
                    const QDateTime rangeEnd(customEnd->date().addDays(1),QTime(0,0),now.timeZone());
                    for(int row=0;row<table->rowCount();++row) {
                        const auto *item=table->item(row,3);
                        const qint64 stamp=item?item->data(Qt::UserRole).toLongLong():0;
                        bool visible=mode=="all";
                        if(mode=="custom")
                            visible=stamp>0 && customStart->date()<=customEnd->date() &&
                                stamp>=rangeStart.toSecsSinceEpoch() && stamp<rangeEnd.toSecsSinceEpoch();
                        else if(mode!="all")
                            visible=stamp>0 && stamp>=cutoff.toSecsSinceEpoch();
                        if(!visible) {
                            QTableWidgetItem *selection=table->item(row,0);
                            if(selection && selection->checkState()==Qt::Checked)
                                selection->setCheckState(Qt::Unchecked);
                        }
                        table->setRowHidden(row,!visible);
                    }
                };
                QObject::connect(dateFilter,qOverload<int>(&QComboBox::currentIndexChanged),table,
                    [applyDateFilter](){applyDateFilter();});
                QObject::connect(customStart,&QDateEdit::dateChanged,table,
                    [applyDateFilter](){applyDateFilter();});
                QObject::connect(customEnd,&QDateEdit::dateChanged,table,
                    [applyDateFilter](){applyDateFilter();});
                table->setEditTriggers(QAbstractItemView::NoEditTriggers);
                table->setSelectionBehavior(QAbstractItemView::SelectRows);
                box->addWidget(table,1);
                const QString thumbnailRoot=cleanupHome+QStringLiteral("/.cache/thumbnails");
                const QString canonicalRoot=QFileInfo(thumbnailRoot).canonicalFilePath();
                auto *details=label(tr(
                    "La caché de paquetes, los distfiles y los directorios work de Ports son solo informativos y no se pueden eliminar desde esta pantalla. Los archivos temporales y las cachés compatibles mantienen sus comprobaciones específicas antes de eliminarlos.",
                    "Package cache, distfiles and Ports work directories are informational only and cannot be deleted from this screen. Supported temporary files and caches retain their specific checks before deletion."),
                    "font-size:10px;color:#64748b;");
                details->setWordWrap(true);
                box->addWidget(details);
                auto *buttons=new QDialogButtonBox(dialog);
                auto *checkOpen=buttons->addButton(
                    tr("Comprobar uso (fstat)","Check active use (fstat)"),QDialogButtonBox::ActionRole);
                auto *removeThumbs=buttons->addButton(
                    tr("Eliminar elementos seleccionados","Delete selected items"),
                    QDialogButtonBox::DestructiveRole);
                removeThumbs->setEnabled(false);
                auto *usageStatus=label(tr(
                    "Selecciona archivos y comprueba si algún proceso los tiene abiertos.",
                    "Select files and check whether any process has them open."),
                    "font-size:10px;color:#64748b;");
                box->addWidget(usageStatus);
                auto *closeButton=buttons->addButton(QDialogButtonBox::Close);
                QObject::connect(closeButton,&QPushButton::clicked,dialog,&QDialog::reject);
                QObject::connect(table,&QTableWidget::itemChanged,dialog,
                    [table,candidates,removeThumbs,usageStatus,tr](QTableWidgetItem *item) {
                        if(item && item->column()==0) {
                            int selected=0;
                            for(int row=0;row<candidates.size();++row) {
                                const QTableWidgetItem *selection=table->item(row,0);
                                if(!selection || !selection->flags().testFlag(Qt::ItemIsUserCheckable) ||
                                    selection->checkState()!=Qt::Checked) continue;
                                selected++;
                            }
                            removeThumbs->setEnabled(false);
                            usageStatus->setText(selected>0 ?
                                tr("La selección ha cambiado. Vuelve a comprobar el uso antes de eliminar.",
                                    "Selection changed. Check active use again before deleting.") :
                                tr("Selecciona elementos para analizar su uso.",
                                    "Select items to check whether they are in use."));
                        }
                    });
                auto distfilesChecked=std::make_shared<bool>(false);
                const auto inspectSelected=[table,candidates,canonicalRoot,cleanupHome,distfilesChecked]() {
                    *distfilesChecked=false;
                    QStringList pathsToCheck;
                    QStringList daemonBusy;
                    bool requiresRoot=false;
                    int selectedCount=0;
                    const QString thumbnailPrefix=canonicalRoot.endsWith(QDir::separator())?
                        canonicalRoot:canonicalRoot+QDir::separator();
                    const uint thumbnailOwner=static_cast<uint>(QFileInfo(cleanupHome).ownerId());
                    for(int row=0;row<candidates.size();++row) {
                        const QTableWidgetItem *item=table->item(row,0);
                        if(!item || !item->flags().testFlag(Qt::ItemIsUserCheckable) ||
                            item->checkState()!=Qt::Checked) continue;
                        const Candidate &candidate=candidates.at(row);
                        if(candidate.kind.startsWith(QStringLiteral("Caché pkg obsoleta")) ||
                            candidate.kind.startsWith(QStringLiteral("Stale pkg cache")))
                            return QPair<bool,QStringList>(false,{QStringLiteral("pkg clean -n identifica estos archivos, pero pkg clean no permite borrar un subconjunto seleccionado. No se eliminará nada desde esta selección.")});
                        if(candidate.kind.startsWith(QStringLiteral("Caché pkg")) ||
                            candidate.kind.startsWith(QStringLiteral("pkg cache")))
                            return QPair<bool,QStringList>(false,{QStringLiteral("La caché completa está gestionada por pkg. La selección individual es informativa; no se eliminarán archivos directamente.")});
                        const QFileInfo info(candidate.path);
                        const QString canonical=info.canonicalFilePath();
                        if(canonical.isEmpty() || info.isSymLink()) return QPair<bool,QStringList>(false,{QStringLiteral("La ruta seleccionada ya no existe o es un enlace simbólico: ")+candidate.path});
                        ++selectedCount;
                        if(candidate.kind==QStringLiteral("Regenerable thumbnails") ||
                            candidate.kind==QStringLiteral("Miniaturas regenerables")) {
                            // User-owned regenerable cache files do not need a
                            // system-wide open-file scan; path and ownership are
                            // checked again immediately before deletion.
                            if(canonicalRoot.isEmpty() || !canonical.startsWith(thumbnailPrefix) ||
                                !info.isFile() || info.ownerId()!=thumbnailOwner)
                                return QPair<bool,QStringList>(false,{QStringLiteral("La miniatura no supera la validación de ruta, tipo o propietario: ")+candidate.path});
                            continue;
                        }
                        if(candidate.kind==QStringLiteral("Build cache") ||
                            candidate.kind==QStringLiteral("Caché de compilación")) {
                            const QString buildHome=candidate.ownerHome;
                            if(buildHome.isEmpty())
                                return QPair<bool,QStringList>(false,{QStringLiteral("No se pudo identificar el propietario de la caché de compilación: ")+candidate.path});
                            const QString canonicalHome=QFileInfo(buildHome).canonicalFilePath();
                            bool insideBuildCache=false;
                            for(const QString &relative:{QStringLiteral(".ccache"),QStringLiteral(".cache/ccache")}) {
                                const QString rootPath=QDir(buildHome).filePath(relative);
                                const QFileInfo rootInfo(rootPath);
                                const QString root=rootInfo.canonicalFilePath();
                                if(rootInfo.isSymLink() || root.isEmpty() || canonicalHome.isEmpty() ||
                                    root!=QDir(canonicalHome).filePath(relative)) continue;
                                const QString prefix=root.endsWith(QDir::separator())?root:root+QDir::separator();
                                if(canonical.startsWith(prefix)) { insideBuildCache=true; break; }
                            }
                            if(!insideBuildCache || !info.isFile() ||
                                info.ownerId()!=static_cast<uint>(QFileInfo(buildHome).ownerId()))
                                return QPair<bool,QStringList>(false,{QStringLiteral("La caché de compilación no supera la validación de ruta, tipo o propietario: ")+candidate.path});
                            if(QFileInfo(buildHome).ownerId()!=QFileInfo(cleanupHome).ownerId())
                                requiresRoot=true;
                            pathsToCheck<<canonical;
                        } else if(candidate.kind==QStringLiteral("Application cache") ||
                            candidate.kind==QStringLiteral("Caché de aplicación")) {
                            const QString appHome=candidate.ownerHome;
                            if(appHome.isEmpty())
                                return QPair<bool,QStringList>(false,{QStringLiteral("No se pudo identificar el usuario propietario de la caché: ")+candidate.path});
                            const QStringList allowedNames={
                                QStringLiteral("fontconfig"),QStringLiteral("mesa_shader_cache"),
                                QStringLiteral("mesa_shader_cache_db"),QStringLiteral("gstreamer-1.0"),
                                QStringLiteral("qtshadercache")
                            };
                            const QString canonicalHome=QFileInfo(appHome).canonicalFilePath();
                            const QString cacheParentPath=appHome+QStringLiteral("/.cache");
                            const QFileInfo cacheParentInfo(cacheParentPath);
                            const QString canonicalCacheParent=cacheParentInfo.canonicalFilePath();
                            bool insideAllowedCache=false;
                            if(!canonicalHome.isEmpty() && !cacheParentInfo.isSymLink() &&
                                canonicalCacheParent==QDir(canonicalHome).filePath(QStringLiteral(".cache"))) {
                                for(const QString &name:allowedNames) {
                                    const QString rootPath=QDir(cacheParentPath).filePath(name);
                                    const QFileInfo rootInfo(rootPath);
                                    const QString root=rootInfo.canonicalFilePath();
                                    if(rootInfo.isSymLink() || root.isEmpty() ||
                                        root!=QDir(canonicalCacheParent).filePath(name)) continue;
                                    const QString prefix=root.endsWith(QDir::separator())?
                                        root:root+QDir::separator();
                                    if(canonical.startsWith(prefix)) { insideAllowedCache=true; break; }
                                }
                            }
                            if(!insideAllowedCache || !info.isFile() ||
                                info.ownerId()!=static_cast<uint>(QFileInfo(appHome).ownerId()))
                                return QPair<bool,QStringList>(false,{QStringLiteral("La caché de aplicación no supera la validación de ruta, tipo o propietario: ")+candidate.path});
                            if(QFileInfo(appHome).ownerId()!=QFileInfo(cleanupHome).ownerId())
                                requiresRoot=true;
                            pathsToCheck<<canonical;
                        } else if(candidate.kind==QStringLiteral("Browser HTTP cache") ||
                            candidate.kind==QStringLiteral("Caché HTTP del navegador")) {
                            bool insideBrowserCache=false;
                            const QString browserHome=candidate.ownerHome;
                            if(browserHome.isEmpty())
                                return QPair<bool,QStringList>(false,{QStringLiteral("No se pudo identificar el usuario propietario de la caché: ")+candidate.path});
                            const QStringList browserCacheBases={
                                QStringLiteral("/.cache/google-chrome"),
                                QStringLiteral("/.cache/chromium"),
                                QStringLiteral("/.cache/mozilla/firefox"),
                                QStringLiteral("/.cache/librewolf")
                            };
                            const QString canonicalBrowserHome=QFileInfo(browserHome).canonicalFilePath();
                            for(const QString &base:browserCacheBases) {
                                const QString rootPath=browserHome+base;
                                const QFileInfo rootInfo(rootPath);
                                const QString browserRoot=rootInfo.canonicalFilePath();
                                const QString expectedRoot=canonicalBrowserHome.isEmpty()?QString():
                                    QDir(canonicalBrowserHome).filePath(base.mid(1));
                                if(rootInfo.isSymLink() || browserRoot.isEmpty() ||
                                    expectedRoot.isEmpty() || browserRoot!=expectedRoot) continue;
                                const QString browserPrefix=browserRoot.endsWith(QDir::separator())?
                                    browserRoot:browserRoot+QDir::separator();
                                if(canonical.startsWith(browserPrefix)) {
                                    insideBrowserCache=true;
                                    break;
                                }
                            }
                            if(!insideBrowserCache || !info.isFile() ||
                                info.ownerId()!=static_cast<uint>(QFileInfo(browserHome).ownerId()))
                                return QPair<bool,QStringList>(false,{QStringLiteral("La caché del navegador no está dentro de las rutas autorizadas o no pertenece al usuario propietario: ")+candidate.path});
                            if(QFileInfo(browserHome).ownerId()!=QFileInfo(cleanupHome).ownerId())
                                requiresRoot=true;
                            pathsToCheck<<canonical;
                        } else if(candidate.kind==QStringLiteral("Ports distfile") ||
                            candidate.kind==QStringLiteral("Distfile de Ports")) {
                            bool insideDistfiles=false;
                            for(const QString &rootPath:{QStringLiteral("/usr/ports/distfiles"),
                                                         QStringLiteral("/var/ports/distfiles")}) {
                                const QFileInfo rootInfo(rootPath);
                                const QString root=rootInfo.canonicalFilePath();
                                if(rootInfo.isSymLink() || !rootInfo.isDir() || root.isEmpty()) continue;
                                const QString prefix=root.endsWith(QDir::separator())?
                                    root:root+QDir::separator();
                                if(canonical.startsWith(prefix)) { insideDistfiles=true; break; }
                            }
                            if(!insideDistfiles || !info.isFile())
                                return QPair<bool,QStringList>(false,{QStringLiteral("El distfile no está dentro de una ruta autorizada o no es un archivo regular: ")+candidate.path});
                            QLocalSocket socket;
                            const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
                                .arg(static_cast<qulonglong>(getuid()));
                            socket.connectToServer(socketPath,QIODevice::ReadWrite);
                            if(!socket.waitForConnected(1500))
                                return QPair<bool,QStringList>(false,{QStringLiteral("No se pudo conectar con el daemon para comprobar el distfile: ")+socket.errorString()});
                            const QByteArray request=QByteArray("CLEANUP_DISTFILE_FSTAT ")+canonical.toUtf8()+QByteArray("\n");
                            if(socket.write(request)!=request.size() || !socket.waitForBytesWritten(1500) ||
                                !socket.waitForReadyRead(6000))
                                return QPair<bool,QStringList>(false,{QStringLiteral("El daemon no respondió a la comprobación fstat del distfile.")});
                            const QByteArray reply=socket.readLine().trimmed();
                            if(reply=="OK BUSY") daemonBusy<<canonical;
                            else if(reply=="OK FREE") *distfilesChecked=true;
                            else return QPair<bool,QStringList>(false,{QStringLiteral("Comprobación privilegiada del distfile fallida: ")+QString::fromUtf8(reply)});
                        } else if(candidate.kind==QStringLiteral("Ports work directory") ||
                            candidate.kind==QStringLiteral("Directorio work de Ports")) {
                            const QString portsRoot=QFileInfo(QStringLiteral("/usr/ports")).canonicalFilePath();
                            const QString relative=QDir(QStringLiteral("/usr/ports")).relativeFilePath(canonical);
                            const QStringList parts=relative.split(QDir::separator(),Qt::SkipEmptyParts);
                            if(portsRoot!=QStringLiteral("/usr/ports") ||
                                !canonical.startsWith(portsRoot+QDir::separator()) ||
                                parts.size()!=3 || parts.last()!=QStringLiteral("work") ||
                                !info.isDir() || info.isSymLink())
                                return QPair<bool,QStringList>(false,{QStringLiteral("El directorio work no supera la validación estructural: ")+candidate.path});
                            // No fstat or process scan for Ports work directories.
                            // The privileged daemon performs a bounded, physical
                            // tree validation immediately before deletion.
                        } else if(candidate.kind==QStringLiteral("Recovery file") ||
                            candidate.kind==QStringLiteral("Archivo de recuperación")) {
                            requiresRoot=true;
                            const QString recoveryRoot=QFileInfo(QStringLiteral("/var/tmp")).canonicalFilePath();
                            const QString relative=QDir(QStringLiteral("/var/tmp")).relativeFilePath(canonical);
                            const QStringList parts=relative.split(QDir::separator(),Qt::SkipEmptyParts);
                            if(recoveryRoot.isEmpty() || !canonical.startsWith(recoveryRoot+QDir::separator()) ||
                                parts.size()<2 || (!parts.first().contains(QStringLiteral("recover"),Qt::CaseInsensitive) &&
                                !parts.first().contains(QStringLiteral("recovery"),Qt::CaseInsensitive)) ||
                                !info.isFile()) return QPair<bool,QStringList>(false,{QStringLiteral("El archivo de recuperación no supera la validación: ")+candidate.path});
                            pathsToCheck<<canonical;
                        } else {
                            requiresRoot=true;
                            pathsToCheck<<canonical;
                        }
                    }
                    if(selectedCount==0) return QPair<bool,QStringList>(false,{QStringLiteral("No hay archivos seleccionados.")});
                    if(pathsToCheck.isEmpty()) return QPair<bool,QStringList>(true,daemonBusy);
                    // Shared system temporary and recovery paths require root.
                    if(requiresRoot && geteuid()!=0)
                        return QPair<bool,QStringList>(false,{QStringLiteral("Se necesitan privilegios de root para inspeccionar estos archivos.")});
                    const QString fstat=QStandardPaths::findExecutable(
                        QStringLiteral("fstat"),{QStringLiteral("/usr/bin"),QStringLiteral("/bin")});
                    if(fstat.isEmpty()) return QPair<bool,QStringList>(false,{QStringLiteral("No se encontró el ejecutable fstat en /usr/bin ni /bin.")});
                    QStringList busy=daemonBusy;
                    for(const QString &path:pathsToCheck) {
                        QProcess process;
                        process.start(fstat,{QStringLiteral("-m"),path});
                        if(!process.waitForStarted(2000))
                            return QPair<bool,QStringList>(false,{QStringLiteral("No se pudo iniciar fstat: ")+process.errorString()});
                        if(!process.waitForFinished(10000))
                            return QPair<bool,QStringList>(false,{QStringLiteral("fstat agotó el tiempo de espera para: ")+path});
                        const QString errors=QString::fromLocal8Bit(process.readAllStandardError()).trimmed();
                        if(process.exitStatus()!=QProcess::NormalExit || process.exitCode()!=0)
                            return QPair<bool,QStringList>(false,{QStringLiteral("fstat terminó con código ")+QString::number(process.exitCode())+
                                (errors.isEmpty()?QString():QStringLiteral(": ")+errors)});
                        if(!errors.isEmpty())
                            return QPair<bool,QStringList>(false,{QStringLiteral("fstat informó: ")+errors});
                        const QString output=QString::fromLocal8Bit(process.readAllStandardOutput());
                        const QStringList lines=output.split(QLatin1Char('\n'),Qt::SkipEmptyParts);
                        if(lines.isEmpty())
                            return QPair<bool,QStringList>(false,{QStringLiteral("fstat no devolvió resultados para: ")+path});
                        if(lines.size()>1) busy<<path;
                    }
                    return QPair<bool,QStringList>(true,busy);
                };
                QObject::connect(checkOpen,&QPushButton::clicked,dialog,
                    [table,candidates,canonicalRoot,removeThumbs,usageStatus,tr,inspectSelected,distfilesChecked]() {
                        int selected=0;
                        for(int row=0;row<table->rowCount();++row) {
                            const QTableWidgetItem *item=table->item(row,0);
                            if(item && item->flags().testFlag(Qt::ItemIsUserCheckable) &&
                                item->checkState()==Qt::Checked) ++selected;
                        }
                        removeThumbs->setEnabled(false);
                        if(selected==0) {
                            usageStatus->setText(tr("No hay archivos seleccionados válidos.",
                                "No valid files are selected."));
                            return;
                        }
                        // pkg cache candidates are classified by pkg clean -n,
                        // not by fstat. Uncheck them before checking other selected
                        // files so they cannot make an unrelated fstat run fail.
                        int pkgManaged=0;
                        for(int row=0;row<candidates.size();++row) {
                            QTableWidgetItem *item=table->item(row,0);
                            if(!item || !item->flags().testFlag(Qt::ItemIsUserCheckable) ||
                                item->checkState()!=Qt::Checked) continue;
                            const QString kind=candidates.at(row).kind;
                            if(kind.startsWith(QStringLiteral("Caché pkg obsoleta")) ||
                                kind.startsWith(QStringLiteral("Stale pkg cache")) ||
                                kind.startsWith(QStringLiteral("Caché pkg")) ||
                                kind.startsWith(QStringLiteral("pkg cache"))) {
                                item->setCheckState(Qt::Unchecked);
                                ++pkgManaged;
                            }
                        }
                        if(pkgManaged>0) {
                            selected=0;
                            for(int row=0;row<table->rowCount();++row) {
                                const QTableWidgetItem *item=table->item(row,0);
                                if(item && item->flags().testFlag(Qt::ItemIsUserCheckable) &&
                                    item->checkState()==Qt::Checked) ++selected;
                            }
                            if(selected==0) {
                                usageStatus->setText(tr(
                                    "Elementos de caché de pkg identificados por pkg clean -n: %1. fstat no se aplica a estos elementos; no se ha eliminado nada.",
                                    "pkg cache items identified by pkg clean -n: %1. fstat does not apply to these items; nothing was deleted.").arg(pkgManaged));
                                return;
                            }
                            usageStatus->setText(tr(
                                "%1 elementos de caché pkg se han excluido de fstat. Se comprobarán los demás elementos seleccionados.",
                                "%1 pkg cache items were excluded from fstat. The other selected items will be checked.").arg(pkgManaged));
                        }
                        // inspectSelected applies the precise privilege policy:
                        // own application/browser caches can be checked as the
                        // owning user; shared system paths and other users need root.
                        const auto result=inspectSelected();
                        if(!result.first) {
                            const QString diagnostic=result.second.isEmpty()?
                                tr("No se pudo completar la comprobación.","The check could not be completed."):
                                result.second.first();
                            usageStatus->setText(tr("Comprobación fstat fallida: %1. No se eliminará ningún archivo.",
                                "fstat check failed: %1. No files will be deleted.").arg(diagnostic));
                        } else if(!result.second.isEmpty()) {
                            for(int row=0;row<candidates.size();++row) {
                                QTableWidgetItem *item=table->item(row,0);
                                if(!item || !item->flags().testFlag(Qt::ItemIsUserCheckable)) continue;
                                const QString canonical=QFileInfo(candidates.at(row).path).canonicalFilePath();
                                if(result.second.contains(canonical)) item->setCheckState(Qt::Unchecked);
                            }
                            usageStatus->setText(tr("%1 archivos están en uso y se han desmarcado automáticamente. Vuelve a comprobar los restantes.",
                                "%1 files are in use and have been unchecked automatically. Check the remaining files again.").arg(result.second.size()));
                        } else {
                            {
                                usageStatus->setText(tr("Comprobación correcta: no se detectó uso activo en los elementos seleccionados. Revisa la confirmación antes de eliminarlos.",
                                    "Check passed: no active use was detected in the selected items. Review the confirmation before deleting them."));
                            }
                            removeThumbs->setEnabled(true);
                        }
                    });
                QObject::connect(removeThumbs,&QPushButton::clicked,dialog,
                    [dialog,candidates,canonicalRoot,cleanupHome,tr,table,inspectSelected,removeThumbs,usageStatus]() {
                        const auto usage=inspectSelected();
                        if(!usage.first || !usage.second.isEmpty()) {
                            removeThumbs->setEnabled(false);
                            usageStatus->setText(tr("La comprobación de uso no ha pasado. No se eliminará ningún archivo.",
                                "The active-use check did not pass. No files will be deleted."));
                            return;
                        }
                        int selectedCount=0;
                        for(int row=0;row<table->rowCount();++row) {
                            const QTableWidgetItem *item=table->item(row,0);
                            if(item && item->flags().testFlag(Qt::ItemIsUserCheckable) &&
                                item->checkState()==Qt::Checked) ++selectedCount;
                        }
                        if(selectedCount==0) return;
                        const QString prompt=tr(
                            "Se eliminarán los %1 archivos seleccionados que superen de nuevo las comprobaciones de ruta, tipo y uso activo. Los directorios de recuperación se conservarán. La antigüedad ya está controlada por el filtro de fechas. Esta acción no se puede deshacer. ¿Continuar?",
                            "%1 selected files will be deleted only if they pass path, type and active-use checks again. Recovery directories will be preserved. File age is controlled by the date filter. This cannot be undone. Continue?").arg(selectedCount);
                        if(QMessageBox::warning(dialog,tr("Confirmar limpieza","Confirm cleanup"),
                            prompt,QMessageBox::Yes|QMessageBox::Cancel,QMessageBox::Cancel)!=QMessageBox::Yes)
                            return;
                        const auto finalUsage=inspectSelected();
                        if(!finalUsage.first || !finalUsage.second.isEmpty()) {
                            removeThumbs->setEnabled(false);
                            usageStatus->setText(tr("El estado de uso ha cambiado o no se pudo verificar. No se eliminó ningún archivo.",
                                "Active-use status changed or could not be verified. No files were deleted."));
                            return;
                        }
                        int removed=0,skippedCount=0;
                        QStringList daemonErrors;
                        const QDateTime now=QDateTime::currentDateTime();
                        const QString tmpRoot=QFileInfo(QStringLiteral("/tmp")).canonicalFilePath();
                        const QString recoveryRoot=QFileInfo(QStringLiteral("/var/tmp")).canonicalFilePath();
                        for(int row=0;row<candidates.size();++row) {
                            const QTableWidgetItem *selection=table->item(row,0);
                            if(!selection || !selection->flags().testFlag(Qt::ItemIsUserCheckable) ||
                                selection->checkState()!=Qt::Checked) continue;
                            const Candidate &candidate=candidates.at(row);
                            const QFileInfo info(candidate.path);
                            const QString canonical=info.canonicalFilePath();
                            if(canonical.isEmpty() || info.isSymLink()) {
                                ++skippedCount; continue;
                            }
                            // The preview is a snapshot. Refuse deletion if the
                            // selected object changed after analysis, even when
                            // its path and active-use checks still pass.
                            if(candidate.modified.isValid() &&
                                info.lastModified()!=candidate.modified) {
                                ++skippedCount;
                                continue;
                            }
                            const QString kind=candidate.kind;
                            if(kind==QStringLiteral("Build cache") ||
    kind==QStringLiteral("Caché de compilación")) {
    if(!candidate.identityValid || !info.isFile() || info.isSymLink() ||
        info.ownerId()!=static_cast<uint>(candidate.ownerUid)) {
        ++skippedCount;
        continue;
    }
    const QString homeCanonical=QFileInfo(candidate.ownerHome).canonicalFilePath();
    const QString canonicalPath=info.canonicalFilePath();
    const QString root1=QDir(homeCanonical).filePath(QStringLiteral(".ccache"));
    const QString root2=QDir(homeCanonical).filePath(QStringLiteral(".cache/ccache"));
    if(homeCanonical.isEmpty() || canonicalPath.isEmpty() ||
        !(canonicalPath.startsWith(root1+QDir::separator()) ||
          canonicalPath.startsWith(root2+QDir::separator()))) {
        ++skippedCount;
        continue;
    }
    QLocalSocket socket;
    const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
        .arg(static_cast<qulonglong>(getuid()));
    socket.connectToServer(socketPath,QIODevice::ReadWrite);
    if(!socket.waitForConnected(2000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (daemon no disponible)"," (daemon unavailable)");
        continue;
    }
    const QByteArray request=QStringLiteral(
        "CLEANUP_BUILD_CACHE_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
        .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
        .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
        .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
        .arg(candidate.ownerUid).arg(candidate.path).toUtf8();
    if(socket.write(request)!=request.size() || !socket.waitForBytesWritten(2000) ||
        !socket.waitForReadyRead(10000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (sin respuesta del daemon)"," (daemon did not respond)");
        continue;
    }
    const QByteArray reply=socket.readLine().trimmed();
    if(reply=="OK DELETED") ++removed;
    else {
        ++skippedCount;
        daemonErrors<<candidate.path+QStringLiteral(": ")+QString::fromUtf8(reply);
    }
    continue;
}
                            if(kind==QStringLiteral("Application cache") ||
    kind==QStringLiteral("Caché de aplicación")) {
    if(!candidate.identityValid || !info.isFile() || info.isSymLink() ||
        info.ownerId()!=static_cast<uint>(candidate.ownerUid)) {
        ++skippedCount;
        continue;
    }
    const QString homeCanonical=QFileInfo(candidate.ownerHome).canonicalFilePath();
    const QString canonicalPath=info.canonicalFilePath();
    const QString cacheParent=QDir(homeCanonical).filePath(QStringLiteral(".cache"));
    const QStringList allowedNames={
        QStringLiteral("fontconfig"),QStringLiteral("mesa_shader_cache"),
        QStringLiteral("mesa_shader_cache_db"),QStringLiteral("gstreamer-1.0"),
        QStringLiteral("qtshadercache")
    };
    bool allowed=false;
    if(!homeCanonical.isEmpty() && !canonicalPath.isEmpty() &&
        QFileInfo(cacheParent).isDir() && !QFileInfo(cacheParent).isSymLink() &&
        QFileInfo(cacheParent).ownerId()==static_cast<uint>(candidate.ownerUid)) {
        for(const QString &name:allowedNames) {
            const QString root=QDir(cacheParent).filePath(name);
            const QFileInfo rootInfo(root);
            const QString canonicalRoot=rootInfo.canonicalFilePath();
            if(rootInfo.isDir() && !rootInfo.isSymLink() &&
                rootInfo.ownerId()==static_cast<uint>(candidate.ownerUid) &&
                canonicalRoot==root && canonicalPath.startsWith(root+QDir::separator())) {
                allowed=true;
                break;
            }
        }
    }
    if(!allowed) {
        ++skippedCount;
        continue;
    }
    QLocalSocket socket;
    const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
        .arg(static_cast<qulonglong>(getuid()));
    socket.connectToServer(socketPath,QIODevice::ReadWrite);
    if(!socket.waitForConnected(2000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (daemon no disponible)"," (daemon unavailable)");
        continue;
    }
    const QByteArray request=QStringLiteral(
        "CLEANUP_APPLICATION_CACHE_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
        .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
        .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
        .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
        .arg(candidate.ownerUid).arg(candidate.path).toUtf8();
    if(socket.write(request)!=request.size() || !socket.waitForBytesWritten(2000) ||
        !socket.waitForReadyRead(10000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (sin respuesta del daemon)"," (daemon did not respond)");
        continue;
    }
    const QByteArray reply=socket.readLine().trimmed();
    if(reply=="OK DELETED") ++removed;
    else {
        ++skippedCount;
        daemonErrors<<candidate.path+QStringLiteral(": ")+QString::fromUtf8(reply);
    }
    continue;
}
                            if(kind==QStringLiteral("Browser HTTP cache") ||
    kind==QStringLiteral("Caché HTTP del navegador")) {
    if(!candidate.identityValid || !info.isFile() || info.isSymLink() ||
        info.ownerId()!=static_cast<uint>(candidate.ownerUid)) {
        ++skippedCount;
        continue;
    }
    const QString browserHome=QFileInfo(candidate.ownerHome).canonicalFilePath();
    const QString canonicalPath=info.canonicalFilePath();
    const QStringList relativeRoots={
        QStringLiteral(".cache/google-chrome"),QStringLiteral(".cache/chromium"),
        QStringLiteral(".cache/mozilla/firefox"),QStringLiteral(".cache/librewolf")
    };
    bool allowed=false;
    if(!browserHome.isEmpty() && !canonicalPath.isEmpty()) {
        for(const QString &relative:relativeRoots) {
            const QString root=QDir(browserHome).filePath(relative);
            const QFileInfo rootInfo(root);
            const QString canonicalRoot=rootInfo.canonicalFilePath();
            if(rootInfo.isDir() && !rootInfo.isSymLink() &&
                rootInfo.ownerId()==static_cast<uint>(candidate.ownerUid) &&
                canonicalRoot==root && canonicalPath.startsWith(root+QDir::separator())) {
                allowed=true;
                break;
            }
        }
    }
    if(!allowed) {
        ++skippedCount;
        continue;
    }
    QLocalSocket socket;
    const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
        .arg(static_cast<qulonglong>(getuid()));
    socket.connectToServer(socketPath,QIODevice::ReadWrite);
    if(!socket.waitForConnected(2000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (daemon no disponible)"," (daemon unavailable)");
        continue;
    }
    const QByteArray request=QStringLiteral(
        "CLEANUP_BROWSER_CACHE_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
        .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
        .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
        .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
        .arg(candidate.ownerUid).arg(candidate.path).toUtf8();
    if(socket.write(request)!=request.size() || !socket.waitForBytesWritten(2000) ||
        !socket.waitForReadyRead(10000)) {
        ++skippedCount;
        daemonErrors<<candidate.path+tr(" (sin respuesta del daemon)"," (daemon did not respond)");
        continue;
    }
    const QByteArray reply=socket.readLine().trimmed();
    if(reply=="OK DELETED") ++removed;
    else {
        ++skippedCount;
        daemonErrors<<candidate.path+QStringLiteral(": ")+QString::fromUtf8(reply);
    }
    continue;
}
                            // Ports work directories and distfiles remain inventory-only.
                            // Do not send deletion requests from the GUI.
                            if(kind==QStringLiteral("Ports work directory") ||
                                kind==QStringLiteral("Directorio work de Ports") ||
                                kind==QStringLiteral("Ports distfile") ||
                                kind==QStringLiteral("Distfile de Ports") ||
                                kind==QStringLiteral("Ports distfile (inventory only)") ||
                                kind==QStringLiteral("Distfile de Ports (solo inventario)")) {
                                ++skippedCount;
                                continue;
                            }
                            if(kind==QStringLiteral("Empty directory") ||
                                kind==QStringLiteral("Directorio vacío")) {
                                if(!candidate.identityValid || tmpRoot!=QStringLiteral("/tmp") ||
                                    !canonical.startsWith(tmpRoot+QDir::separator()) ||
                                    !info.isDir() || info.isSymLink() ||
                                    !QDir(canonical).entryList(
                                        QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden|QDir::System).isEmpty()) {
                                    ++skippedCount;
                                    continue;
                                }
                                QLocalSocket socket;
                                const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
                                    .arg(static_cast<qulonglong>(getuid()));
                                socket.connectToServer(socketPath,QIODevice::ReadWrite);
                                if(!socket.waitForConnected(2000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray request=QStringLiteral(
                                    "CLEANUP_TMP_EMPTY_DIR_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
                                    .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
                                    .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
                                    .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
                                    .arg(candidate.ownerUid).arg(canonical).toUtf8();
                                if(socket.write(request)!=request.size() ||
                                    !socket.waitForBytesWritten(2000) ||
                                    !socket.waitForReadyRead(10000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray reply=socket.readLine().trimmed();
                                if(reply=="OK DELETED") ++removed;
                                else {
                                    ++skippedCount;
                                    if(reply.startsWith("ERROR"))
                                        daemonErrors<<QString::fromUtf8(reply);
                                }
                                continue;
                            }
                            if(kind==QStringLiteral("Temporary") ||
                                kind==QStringLiteral("Temporal")) {
                                const QString canonicalTmpRoot=tmpRoot;
                                if(!candidate.identityValid || canonicalTmpRoot!=QStringLiteral("/tmp") ||
                                    !canonical.startsWith(canonicalTmpRoot+QDir::separator()) ||
                                    !info.isFile() || info.isSymLink()) {
                                    ++skippedCount;
                                    continue;
                                }
                                QLocalSocket socket;
                                const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
                                    .arg(static_cast<qulonglong>(getuid()));
                                socket.connectToServer(socketPath,QIODevice::ReadWrite);
                                if(!socket.waitForConnected(2000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray request=QStringLiteral(
                                    "CLEANUP_TMP_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
                                    .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
                                    .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
                                    .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
                                    .arg(candidate.ownerUid).arg(canonical).toUtf8();
                                if(socket.write(request)!=request.size() ||
                                    !socket.waitForBytesWritten(2000) ||
                                    !socket.waitForReadyRead(10000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray reply=socket.readLine().trimmed();
                                if(reply=="OK DELETED") ++removed;
                                else {
                                    ++skippedCount;
                                    if(reply.startsWith("ERROR"))
                                        daemonErrors<<QString::fromUtf8(reply);
                                }
                                continue;
                            }
                            if(kind==QStringLiteral("Recovery file") ||
                                kind==QStringLiteral("Archivo de recuperación")) {
                                if(!candidate.identityValid ||
                                    !canonical.startsWith(QStringLiteral("/var/tmp/")) ||
                                    !info.isFile() || info.isSymLink()) {
                                    ++skippedCount;
                                    continue;
                                }
                                QLocalSocket socket;
                                const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
                                    .arg(static_cast<qulonglong>(getuid()));
                                socket.connectToServer(socketPath,QIODevice::ReadWrite);
                                if(!socket.waitForConnected(2000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray request=QStringLiteral(
                                    "CLEANUP_RECOVERY_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
                                    .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
                                    .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
                                    .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
                                    .arg(candidate.ownerUid).arg(canonical).toUtf8();
                                if(socket.write(request)!=request.size() ||
                                    !socket.waitForBytesWritten(2000) ||
                                    !socket.waitForReadyRead(10000)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QByteArray reply=socket.readLine().trimmed();
                                if(reply=="OK DELETED") ++removed;
                                else {
                                    ++skippedCount;
                                    if(reply.startsWith("ERROR"))
                                        daemonErrors<<QString::fromUtf8(reply);
                                }
                                continue;
                            }
                            // Shared temporary files, recovery files and empty
                            // temporary directories must be removed by the privileged
                            // daemon using directory-descriptor validation. The GUI
                            // must not unlink these paths directly.
                            if(kind==QStringLiteral("Recovery file") ||
                                kind==QStringLiteral("Archivo de recuperación") ||
                                kind==QStringLiteral("Empty directory") ||
                                kind==QStringLiteral("Directorio vacío") ||
                                kind==QStringLiteral("Temporary") ||
                                kind==QStringLiteral("Temporal")) {
                                ++skippedCount;
                                continue;
                            }
                            if(kind==QStringLiteral("Regenerable thumbnails") ||
                                kind==QStringLiteral("Miniaturas regenerables")) {
                                if(!candidate.identityValid || !info.isFile() || info.isSymLink() ||
                                    info.ownerId()!=static_cast<uint>(candidate.ownerUid)) {
                                    ++skippedCount;
                                    continue;
                                }
                                const QString thumbnailHome=QFileInfo(candidate.ownerHome).canonicalFilePath();
                                const QString thumbnailRoot=QDir(thumbnailHome).filePath(QStringLiteral(".cache/thumbnails"));
                                const QFileInfo rootInfo(thumbnailRoot);
                                const QString canonicalThumbnailRoot=rootInfo.canonicalFilePath();
                                if(thumbnailHome.isEmpty() || rootInfo.isSymLink() || !rootInfo.isDir() ||
                                    rootInfo.ownerId()!=static_cast<uint>(candidate.ownerUid) ||
                                    canonicalThumbnailRoot!=thumbnailRoot ||
                                    !canonical.startsWith(thumbnailRoot+QDir::separator())) {
                                    ++skippedCount;
                                    continue;
                                }
                                QLocalSocket socket;
                                const QString socketPath=QStringLiteral("/var/run/airbotz-readonly-%1.sock")
                                    .arg(static_cast<qulonglong>(getuid()));
                                socket.connectToServer(socketPath,QIODevice::ReadWrite);
                                if(!socket.waitForConnected(2000)) {
                                    ++skippedCount;
                                    daemonErrors<<candidate.path+tr(" (daemon no disponible)"," (daemon unavailable)");
                                    continue;
                                }
                                const QByteArray request=QStringLiteral(
                                    "CLEANUP_THUMBNAIL_DELETE %1 %2 %3 %4 %5 %6 %7 %8 %9\n")
                                    .arg(candidate.device).arg(candidate.inode).arg(candidate.size)
                                    .arg(candidate.mtimeSec).arg(candidate.mtimeNsec)
                                    .arg(candidate.ctimeSec).arg(candidate.ctimeNsec)
                                    .arg(candidate.ownerUid).arg(candidate.path).toUtf8();
                                if(socket.write(request)!=request.size() || !socket.waitForBytesWritten(2000) ||
                                    !socket.waitForReadyRead(10000)) {
                                    ++skippedCount;
                                    daemonErrors<<candidate.path+tr(" (sin respuesta del daemon)"," (daemon did not respond)");
                                    continue;
                                }
                                const QByteArray reply=socket.readLine().trimmed();
                                if(reply=="OK DELETED") ++removed;
                                else {
                                    ++skippedCount;
                                    daemonErrors<<candidate.path+QStringLiteral(": ")+QString::fromUtf8(reply);
                                }
                                continue;
                            }
                            // Unknown or inventory-only candidate kinds never reach unlink.
                            ++skippedCount;
                            continue;
                        }
                        QString summary=tr("Archivos eliminados: %1\\nElementos omitidos: %2",
                            "Files deleted: %1\\nItems skipped: %2").arg(removed).arg(skippedCount);
                        if(!daemonErrors.isEmpty()) {
                            summary+=QStringLiteral("\\n\\n")+tr("Detalles del daemon:","Daemon details:");
                            for(int i=0;i<daemonErrors.size() && i<10;++i)
                                summary+=QStringLiteral("\\n")+daemonErrors.at(i);
                        }
                        QMessageBox::information(dialog,tr("Limpieza completada","Cleanup completed"),summary);
                        dialog->accept();
                    });
                box->addWidget(buttons);
                dialog->exec();
                dialog->deleteLater();
            });
            tabs->addTab(tab.first,tabIcon(QStyle::SP_DriveNetIcon,QColor("#0f766e")),uiText("protection.module.cleanup"));
        }
        // PRIVACIDAD
        {
            auto tab=makeTab(uiText("protection.privacy.title"),
                uiText("protection.privacy.description"));
            auto *layout=tab.second;
            auto *metrics=new QGridLayout;
            metrics->setSpacing(9);
            metrics->addWidget(makeCard(uiText("protection.privacy.granted"),"8",uiText("protection.privacy.example_data"),"#2563eb"),0,0);
            metrics->addWidget(makeCard(uiText("protection.privacy.sensitive"),"3",uiText("protection.privacy.sensitive_detail"),"#b45309"),0,1);
            metrics->addWidget(makeCard(uiText("protection.privacy.flagged_sites"),"2",uiText("protection.privacy.review_needed"),"#dc2626"),0,2);
            metrics->addWidget(makeCard(uiText("protection.privacy.tracking_protection"),uiText("protection.severity.high"),uiText("protection.privacy.simulated_config"),"#0f766e"),0,3);
            layout->addLayout(metrics);
            auto *permissions=panel();
            auto *pv=new QVBoxLayout(permissions);
            pv->setContentsMargins(12,10,12,10);
            pv->setSpacing(7);
            pv->addWidget(label(uiText("protection.privacy.site_permissions_demo"),
                "font-size:10px;font-weight:800;color:#334155;"));
            pv->addWidget(makeTable({uiText("protection.col.site"),uiText("protection.col.permission"),uiText("protection.col.status"),uiText("protection.col.assessment")},
                {{"meet.example",uiText("protection.permission.camera_microphone"),uiText("protection.permission.allowed"),uiText("protection.state.review")},
                 {"maps.example",uiText("protection.permission.location"),uiText("protection.permission.ask"),uiText("protection.state.controlled")},
                 {"news.example",uiText("protection.permission.notifications"),uiText("protection.permission.allowed"),uiText("protection.state.review")},
                 {"shop.example",uiText("protection.permission.popups"),uiText("protection.permission.blocked"),uiText("protection.state.ok")}}));
            layout->addWidget(permissions,1);
            addNote(layout,uiText("protection.privacy.disclaimer"));
            tabs->addTab(tab.first,tabIcon(QStyle::SP_FileDialogContentsView,QColor("#15803d")),uiText("protection.module.privacy"));
        }

        // HISTORIAL
        {
            auto tab=makeTab(uiText("protection.history.title"),
                uiText("protection.history.description"));
            auto *layout=tab.second;
            auto *metrics=new QGridLayout;
            metrics->setSpacing(9);
            metrics->addWidget(makeCard(uiText("protection.history.events"),"24",uiText("protection.history.example_history"),"#2563eb"),0,0);
            metrics->addWidget(makeCard(uiText("protection.history.alerts"),"4",uiText("protection.history.alert_detail"),"#dc2626"),0,1);
            metrics->addWidget(makeCard(uiText("protection.history.automatic_actions"),"0",uiText("protection.history.disabled_by_design"),"#0f766e"),0,2);
            metrics->addWidget(makeCard(uiText("protection.history.retention"),uiText("protection.history.30_days"),uiText("protection.history.proposed_policy"),"#64748b"),0,3);
            layout->addLayout(metrics);
            auto *history=panel();
            auto *hv=new QVBoxLayout(history);
            hv->setContentsMargins(12,10,12,10);
            hv->setSpacing(7);
            hv->addWidget(label(uiText("protection.history.recent_demo"),
                "font-size:10px;font-weight:800;color:#334155;"));
            hv->addWidget(makeTable({uiText("protection.col.date"),uiText("protection.col.module"),uiText("protection.col.action"),uiText("security.integrity.col.result")},
                {{"2026-12-14 14:32",uiText("protection.module.browsers"),uiText("protection.history.extension_assessment"),uiText("protection.state.review")},
                 {"2026-12-14 14:18",uiText("protection.module.privacy"),uiText("protection.history.permissions_review"),uiText("protection.state.warning")},
                 {"2026-12-14 13:55",uiText("protection.module.cleanup"),uiText("protection.history.cache_detection"),uiText("protection.state.pending")},
                 {"2026-12-14 12:40",uiText("protection.tab.antivirus"),uiText("protection.history.demo_scan"),uiText("protection.state.simulated")}}));
            layout->addWidget(history,1);
            addNote(layout,uiText("protection.history.disclaimer"));
            tabs->addTab(tab.first,tabIcon(QStyle::SP_FileDialogDetailedView,QColor("#475569")),uiText("protection.tab.history"));
        }

        root->addWidget(tabs,1);
        return page;
    }

    void applySettingsPreview(const QString &themeName,const QString &accentName) {
        static const QPalette systemPalette=QApplication::palette();
        const bool dark=themeName=="dark" ||
            (themeName=="system" && systemPalette.color(QPalette::Window).lightness()<128);
        const QMap<QString,QString> accents={
            {"blue","#2563eb"},{"green","#16a34a"},{"purple","#7c3aed"},{"orange","#ea580c"}
        };
        const QString accentColor=accents.value(accentName,"#2563eb");
        QPalette palette=QApplication::palette();
        palette.setColor(QPalette::Window,QColor(dark?"#111827":"#f4f6fa"));
        palette.setColor(QPalette::WindowText,QColor(dark?"#f1f5f9":"#172338"));
        palette.setColor(QPalette::Base,QColor(dark?"#1f2937":"#ffffff"));
        palette.setColor(QPalette::AlternateBase,QColor(dark?"#273449":"#f8fafc"));
        palette.setColor(QPalette::Text,QColor(dark?"#e5e7eb":"#334155"));
        palette.setColor(QPalette::Button,QColor(dark?"#273449":"#f8fafc"));
        palette.setColor(QPalette::ButtonText,QColor(dark?"#e5e7eb":"#334155"));
        palette.setColor(QPalette::Highlight,QColor(accentColor));
        palette.setColor(QPalette::HighlightedText,Qt::white);

        const QString surface=dark?"#1f2937":"#ffffff";
        const QString background=dark?"#111827":"#f4f6fa";
        const QString foreground=dark?"#e5e7eb":"#334155";
        const QString border=dark?"#374151":"#e6ebf2";
        const QString muted=dark?"#a8b5c7":"#64748b";
        const QString accentSurface=dark?"#263b5b":"#eaf2ff";
        const QString tileSurface=dark?"#273449":"#f8fafc";

        auto applyTheme=[this,palette,dark,surface,background,foreground,border,muted,
                         accentColor,accentSurface,tileSurface] {
            QApplication::setPalette(palette);
            setStyleSheet(baseStyleSheet+QString(R"(
                QMainWindow, #workspace, #workspace QStackedWidget { background:%1; }
                #panel { background:%2; border:1px solid %3; }
                #areaTile { background:%9; border:1px solid %3; }
                #auditRecommendationTile { background:%7; border:1px solid %6; border-radius:8px; }
                QLabel#auditEvidenceText { color:%4; }
                QLabel#auditRecommendationText { color:%4; }
                QLineEdit, QComboBox, QSpinBox, QDateEdit {
                    background:%2; color:%4; border:1px solid %3; padding:9px 11px;
                    border-radius:8px; min-height:20px;
                }
                QHeaderView::section { background:%1; color:%5; border-color:%3; }
                QTableWidget, QTableView, QTreeWidget, QListWidget {
                    background:%2; alternate-background-color:%1; color:%4;
                    gridline-color:%3; outline:0;
                }
                QTableWidget::item, QTableView::item, QTreeWidget::item, QListWidget::item {
                    background:%2; color:%4; border-bottom:1px solid %3;
                }
                QTableWidget::item:selected, QTableView::item:selected,
                QTreeWidget::item:selected, QListWidget::item:selected {
                    background:%7; color:%4;
                }
                QTabBar::tab { background:%1; color:%5; border-color:%3; }
                QTabBar::tab:hover:!selected { background:%8; color:%4; border-color:%3; }
                QTabBar::tab:selected { background:%2; color:%6; border-color:%3; }
                QTabBar::tab:selected:hover { background:%2; color:%6; border-color:%6; }
                QPushButton#quick { background:%1; color:%4; border:1px solid %3; }
                QPushButton#quick:hover { background:%8; color:%6; border-color:%6; }
                QPushButton#filterChip:hover { background:%8; color:%4; border-color:%6; }
                QCheckBox { color:%4; spacing:9px; }
                QCheckBox::indicator { width:17px; height:17px; }
                QPushButton[nav="true"]:checked { border-left-color:%6; }
            )").arg(background,surface,border,foreground,muted,accentColor)
                .arg(accentSurface,dark?"#334155":"#eef2f7")
                .arg(tileSurface));

            const QMap<QString,QString> replacements={
                {"#172338",dark?"#f1f5f9":"#172338"},
                {"#334155",dark?"#e2e8f0":"#334155"},
                {"#536176",dark?"#cbd5e1":"#536176"},
                {"#526176",dark?"#cbd5e1":"#526176"},
                {"#475569",dark?"#cbd5e1":"#475569"},
                {"#64748b",dark?"#a8b5c7":"#64748b"},
                {"#68758a",dark?"#a8b5c7":"#68758a"},
                {"#8491a5",dark?"#94a3b8":"#8491a5"},
                {"#8793a5",dark?"#94a3b8":"#8793a5"},
                {"#94a3b8",dark?"#94a3b8":"#94a3b8"},
                {"#f4f6fa",background},
                {"#ffffff",surface},
                {"#f8fafc",dark?"#273449":"#f8fafc"},
                {"#edf1f5",dark?"#374151":"#edf1f5"},
                {"#edf2f7",dark?"#273449":"#edf2f7"},
                {"#e9eef5",dark?"#273449":"#e9eef5"},
                {"#f1f5f9",dark?"#273449":"#f1f5f9"},
                {"#e6ebf2",border},
                {"#e1e7ef",border},
                {"#dfe6ef",border},
                {"#e2e8f0",dark?"#374151":"#e2e8f0"},
                {"#e5eaf1",border},
                {"#dbe3ed",border},
                {"#1d4ed8",accentColor},
                {"#2563eb",accentColor},
                {"#60a5fa",accentColor},
                {"#eaf2ff",accentSurface},
                {"#e8f1ff",accentSurface},
                {"#eff6ff",accentSurface},
                {"#bfdbfe",border},
                {"#fff7ed",dark?"#3b2b1f":"#fff7ed"},
                {"#9a3412",dark?"#fdba74":"#9a3412"},
                {"#fed7aa",dark?"#7c4a2d":"#fed7aa"}
            };
            const auto widgets=findChildren<QWidget*>();
            for(QWidget *widget:widgets) {
                const QString current=widget->styleSheet();
                const QString lastThemed=widget->property("airbotzLastThemedStyleSheet").toString();
                if(!widget->property("airbotzOriginalStyleSheet").isValid() ||
                   current!=lastThemed)
                    widget->setProperty("airbotzOriginalStyleSheet",current);
                const QString original=widget->property("airbotzOriginalStyleSheet").toString();
                QString themed;
                int position=0;
                const QRegularExpression colorToken(QStringLiteral("#[0-9a-fA-F]{6}"));
                auto matches=colorToken.globalMatch(original);
                while(matches.hasNext()) {
                    const auto match=matches.next();
                    themed+=original.mid(position,match.capturedStart()-position);
                    const QString token=match.captured().toLower();
                    themed+=replacements.value(token,match.captured());
                    position=match.capturedEnd();
                }
                themed+=original.mid(position);
                if(widget->styleSheet()!=themed)
                    widget->setStyleSheet(themed);
                widget->setProperty("airbotzLastThemedStyleSheet",themed);
                if(auto *table=qobject_cast<QTableWidget*>(widget)) {
                    const QBrush oldText=QBrush(QColor("#536176"));
                    const QBrush oldTextAlt=QBrush(QColor("#526176"));
                    const QBrush oldTextDark=QBrush(QColor("#475569"));
                    const QBrush newText=QBrush(QColor(dark?"#cbd5e1":"#536176"));
                    for(int row=0;row<table->rowCount();++row) {
                        for(int column=0;column<table->columnCount();++column) {
                            auto *item=table->item(row,column);
                            if(!item) continue;
                            const QColor itemColor=item->foreground().color();
                            if(itemColor==oldText.color() || itemColor==oldTextAlt.color() ||
                               itemColor==oldTextDark.color())
                                item->setForeground(newText);
                        }
                    }
                }
            }

            // Network & Firewall and Security tables own viewport/header
            // widgets which may retain the light palette inherited before preview.
            for(QTabWidget *sectionTabs : {networkFirewallTabs,securityTabs,servicesTabs,protectionTabs}) {
                if(!sectionTabs) continue;
                const QColor tableBase(dark?"#1f2937":"#ffffff");
                const QColor tableAlternate(dark?"#273449":"#f8fafc");
                const QColor tableText(dark?"#e5e7eb":"#334155");
                const QColor headerBase(dark?"#273449":"#f1f5f9");
                const QColor headerText(dark?"#cbd5e1":"#64748b");
                const QColor tableBorder(dark?"#374151":"#e2e8f0");
                for(QTableWidget *table:sectionTabs->findChildren<QTableWidget*>()) {
                    QPalette tablePalette=table->palette();
                    tablePalette.setColor(QPalette::Base,tableBase);
                    tablePalette.setColor(QPalette::AlternateBase,tableAlternate);
                    tablePalette.setColor(QPalette::Text,tableText);
                    tablePalette.setColor(QPalette::Window,tableBase);
                    tablePalette.setColor(QPalette::WindowText,tableText);
                    tablePalette.setColor(QPalette::Highlight,QColor(accentColor));
                    tablePalette.setColor(QPalette::HighlightedText,Qt::white);
                    table->setPalette(tablePalette);
                    table->setAutoFillBackground(true);
                    table->setAlternatingRowColors(true);
                    table->viewport()->setPalette(tablePalette);
                    table->viewport()->setAutoFillBackground(true);
                    const QString tableStyle=QString(
                        "QTableWidget{background:%1;color:%2;alternate-background-color:%3;"
                        "gridline-color:%4;selection-background-color:%5;selection-color:#ffffff;}"
                        "QTableWidget::item{background-color:%1;color:%2;}"
                        "QTableWidget::item:alternate{background-color:%3;color:%2;}"
                        "QTableWidget::item:selected{background-color:%5;color:#ffffff;}")
                        .arg(tableBase.name(),tableText.name(),tableAlternate.name(),
                             tableBorder.name(),QColor(accentColor).name());
                    table->setStyleSheet(tableStyle);
                    table->viewport()->setStyleSheet(QString(
                        "background-color:%1;color:%2;").arg(tableBase.name(),tableText.name()));

                    QHeaderView *header=table->horizontalHeader();
                    QPalette headerPalette=header->palette();
                    headerPalette.setColor(QPalette::Button,headerBase);
                    headerPalette.setColor(QPalette::ButtonText,headerText);
                    headerPalette.setColor(QPalette::Window,headerBase);
                    headerPalette.setColor(QPalette::WindowText,headerText);
                    header->setPalette(headerPalette);
                    header->setAutoFillBackground(true);
                    header->setStyleSheet(QString(
                        "QHeaderView::section{background:%1;color:%2;border:0;"
                        "border-bottom:1px solid %3;padding:8px 7px;}")
                        .arg(headerBase.name(),headerText.name(),tableBorder.name()));
                }
                for(QTreeWidget *tree:sectionTabs->findChildren<QTreeWidget*>()) {
                    QPalette treePalette=tree->palette();
                    treePalette.setColor(QPalette::Base,tableBase);
                    treePalette.setColor(QPalette::AlternateBase,tableAlternate);
                    treePalette.setColor(QPalette::Text,tableText);
                    treePalette.setColor(QPalette::Window,tableBase);
                    treePalette.setColor(QPalette::WindowText,tableText);
                    treePalette.setColor(QPalette::Highlight,QColor(accentColor));
                    treePalette.setColor(QPalette::HighlightedText,Qt::white);
                    tree->setPalette(treePalette);
                    tree->setAutoFillBackground(true);
                    tree->setAlternatingRowColors(true);
                    tree->viewport()->setPalette(treePalette);
                    tree->viewport()->setAutoFillBackground(true);
                    tree->setStyleSheet(QString(
                        "QTreeWidget{background:%1;color:%2;alternate-background-color:%3;border:1px solid %4;}"
                        "QTreeWidget::item{background:%1;color:%2;border-bottom:1px solid %4;padding:5px 4px;}"
                        "QTreeWidget::item:alternate{background:%3;color:%2;}"
                        "QTreeWidget::item:selected{background:%5;color:#ffffff;}"
                        "QHeaderView::section{background:%6;color:%7;border:0;border-bottom:1px solid %4;padding:8px 7px;}")
                        .arg(tableBase.name(),tableText.name(),tableAlternate.name(),tableBorder.name(),
                             QColor(accentColor).name(),headerBase.name(),headerText.name()));
                    QHeaderView *header=tree->header();
                    QPalette headerPalette=header->palette();
                    headerPalette.setColor(QPalette::Button,headerBase);
                    headerPalette.setColor(QPalette::ButtonText,headerText);
                    headerPalette.setColor(QPalette::Window,headerBase);
                    headerPalette.setColor(QPalette::WindowText,headerText);
                    header->setPalette(headerPalette);
                    header->setAutoFillBackground(true);
                }
            }
        };

        if(!themePreviewInitialized || !centralWidget()) {
            applyTheme();
            themePreviewInitialized=true;
            return;
        }
        if(!themeOpacityEffect) {
            themeOpacityEffect=new QGraphicsOpacityEffect(centralWidget());
            themeOpacityEffect->setOpacity(1.0);
            centralWidget()->setGraphicsEffect(themeOpacityEffect);
        }
        if(themeOpacityAnimation) {
            themeOpacityAnimation->stop();
            themeOpacityAnimation->deleteLater();
            themeOpacityAnimation=nullptr;
        }
        auto *fadeOut=new QPropertyAnimation(themeOpacityEffect,"opacity",this);
        themeOpacityAnimation=fadeOut;
        fadeOut->setDuration(90);
        fadeOut->setEasingCurve(QEasingCurve::InOutQuad);
        fadeOut->setStartValue(themeOpacityEffect->opacity());
        fadeOut->setEndValue(0.88);
        QObject::connect(fadeOut,&QPropertyAnimation::finished,this,
            [this,applyTheme,fadeOut] {
                fadeOut->deleteLater();
                applyTheme();
                auto *fadeIn=new QPropertyAnimation(themeOpacityEffect,"opacity",this);
                themeOpacityAnimation=fadeIn;
                fadeIn->setDuration(180);
                fadeIn->setEasingCurve(QEasingCurve::InOutQuad);
                fadeIn->setStartValue(themeOpacityEffect->opacity());
                fadeIn->setEndValue(1.0);
                QObject::connect(fadeIn,&QPropertyAnimation::finished,this,[this,fadeIn] {
                    if(themeOpacityAnimation==fadeIn) themeOpacityAnimation=nullptr;
                    fadeIn->deleteLater();
                });
                fadeIn->start();
            });
        fadeOut->start();
    }

    QWidget *settingsPage() {
        auto *page=new QWidget;
        auto *root=new QVBoxLayout(page);
        root->setContentsMargins(0,0,0,0);
        root->setSpacing(14);

        auto makeSection=[&](const QString &heading,const QString &description) {
            auto *card=panel();
            auto *layout=new QVBoxLayout(card);
            layout->setContentsMargins(20,17,20,18);
            layout->setSpacing(7);
            auto *title=label(heading,"font-size:13px;font-weight:800;color:#172338;");
            layout->addWidget(title);
            if(!description.isEmpty()) {
                auto *hint=label(description,"font-size:10px;color:#64748b;");
                hint->setWordWrap(true);
                layout->addWidget(hint);
            }
            return qMakePair(card,layout);
        };
        auto *intro=panel();
        auto *introLayout=new QVBoxLayout(intro);
        introLayout->setContentsMargins(20,17,20,17);
        introLayout->setSpacing(5);
        introLayout->addWidget(label(uiText("settings.title"),
            "font-size:20px;font-weight:800;color:#172338;"));
        auto *introText=label(uiText("settings.description"),
            "font-size:11px;color:#64748b;");
        introText->setWordWrap(true);
        introLayout->addWidget(introText);
        root->addWidget(intro);

        auto fieldWidget=[](const QString &caption,QComboBox *combo) {
            auto *field=new QWidget;
            auto *layout=new QVBoxLayout(field);
            layout->setContentsMargins(0,0,0,0);
            layout->setSpacing(7);
            auto *name=new QLabel(caption);
            name->setStyleSheet("font-size:11px;font-weight:700;color:#475569;");
            layout->addWidget(name);
            combo->setMinimumHeight(42);
            combo->setMinimumWidth(230);
            layout->addWidget(combo);
            return field;
        };

        auto appearance=makeSection(uiText("settings.appearance"),uiText("settings.description"));
        auto *theme=new QComboBox;
        theme->addItem(uiText("settings.theme.light"),"light");
        theme->addItem(uiText("settings.theme.dark"),"dark");
        theme->addItem(uiText("settings.theme.system"),"system");
        auto *accent=new QComboBox;
        accent->addItem(uiText("settings.accent.blue"),"blue");
        accent->addItem(uiText("settings.accent.green"),"green");
        accent->addItem(uiText("settings.accent.purple"),"purple");
        accent->addItem(uiText("settings.accent.orange"),"orange");
        auto *appearanceGrid=new QGridLayout;
        appearanceGrid->setHorizontalSpacing(20);
        appearanceGrid->setVerticalSpacing(12);
        appearanceGrid->addWidget(fieldWidget(uiText("settings.theme"),theme),0,0);
        appearanceGrid->addWidget(fieldWidget(uiText("settings.accent"),accent),0,1);
        appearance.second->addLayout(appearanceGrid);
        root->addWidget(appearance.first);

        auto regional=makeSection(uiText("settings.region"),QString());
        auto *language=new QComboBox;
        language->addItem(uiText("settings.language.es"),"es");
        language->addItem(uiText("settings.language.en"),"en");
        language->addItem(uiText("settings.language.et"),"et");
        language->addItem(uiText("settings.language.nl"),"nl");
        language->addItem(uiText("settings.language.fr"),"fr");
        language->addItem(uiText("settings.language.pt"),"pt");
        language->addItem(uiText("settings.language.zh"),"zh");
        language->addItem(uiText("settings.language.hi"),"hi");
        language->addItem(uiText("settings.language.ru"),"ru");
        language->addItem(uiText("settings.language.ar"),"ar");
        auto *clock=new QComboBox;
        clock->addItem(uiText("settings.time.24"),"24h");
        clock->addItem(uiText("settings.time.12"),"12h");
        auto *regionalGrid=new QGridLayout;
        regionalGrid->setHorizontalSpacing(20);
        regionalGrid->setVerticalSpacing(12);
        regionalGrid->addWidget(fieldWidget(uiText("settings.language"),language),0,0);
        regionalGrid->addWidget(fieldWidget(uiText("settings.time"),clock),0,1);
        regional.second->addLayout(regionalGrid);
        root->addWidget(regional.first);

        auto behavior=makeSection(uiText("settings.behavior"),uiText("settings.behavior.note"));
        auto *checks=new QGridLayout;
        checks->setHorizontalSpacing(24);
        auto *tray=new QCheckBox(uiText("settings.tray"));
        auto *startMinimized=new QCheckBox(uiText("settings.minimized"));
        tray->setMinimumHeight(34);
        startMinimized->setMinimumHeight(34);
        checks->addWidget(tray,0,0);
        checks->addWidget(startMinimized,0,1);
        behavior.second->addLayout(checks);
        root->addWidget(behavior.first);

        auto *footer=panel();
        auto *footerLayout=new QHBoxLayout(footer);
        footerLayout->setContentsMargins(18,12,18,12);
        auto *status=label(uiText("settings.unsaved"),"font-size:10px;color:#64748b;");
        footerLayout->addWidget(status,1);
        auto *save=new QPushButton(uiText("settings.save"));
        save->setObjectName("quick");
        save->setMinimumHeight(42);
        save->setMinimumWidth(170);
        save->setCursor(Qt::PointingHandCursor);
        footerLayout->addWidget(save);
        root->addWidget(footer);
        root->addStretch(1);

        QSettings settings("AirBotz","AirBotz");
        auto selectData=[](QComboBox *combo,const QString &value) {
            const int index=combo->findData(value);
            if(index>=0) combo->setCurrentIndex(index);
        };
        selectData(theme,settings.value("gui/theme","light").toString());
        selectData(accent,settings.value("gui/accent","blue").toString());
        selectData(language,settings.value("gui/language","es").toString());
        selectData(clock,settings.value("gui/time_format","24h").toString());
        tray->setChecked(settings.value("gui/system_tray",false).toBool());
        startMinimized->setChecked(settings.value("gui/start_minimized",false).toBool());
        auto preview=[this,theme,accent,status] {
            applySettingsPreview(theme->currentData().toString(),accent->currentData().toString());
            status->setText(uiText("settings.unsaved"));
        };
        QObject::connect(theme,&QComboBox::currentIndexChanged,this,[preview](int){preview();});
        QObject::connect(accent,&QComboBox::currentIndexChanged,this,[preview](int){preview();});
        QObject::connect(save,&QPushButton::clicked,this,[=] {
            QSettings stored("AirBotz","AirBotz");
            stored.setValue("gui/theme",theme->currentData().toString());
            stored.setValue("gui/accent",accent->currentData().toString());
            stored.setValue("gui/language",language->currentData().toString());
            stored.setValue("gui/time_format",clock->currentData().toString());
            stored.setValue("gui/system_tray",tray->isChecked());
            stored.setValue("gui/start_minimized",startMinimized->isChecked());
            stored.sync();
            if(stored.status()==QSettings::NoError)
                status->setText(uiText("settings.saved")+" "+uiText("settings.restart"));
            else
                status->setText(uiText("settings.save_error"));
        });
        return page;
    }

    QWidget *demoIntegrationPage(const QString &heading,const QString &subtitle,
        const QStringList &metrics,const QStringList &columns,
        const QList<QStringList> &rows,const QString &detail) {
        auto *page=new QWidget;
        auto *v=new QVBoxLayout(page);
        v->setContentsMargins(0,0,0,0); v->setSpacing(10);

        auto *banner=panel(); auto *bv=new QHBoxLayout(banner);
        bv->setContentsMargins(14,10,14,10);
        auto *demo=label(uiText("common.demo_fictitious"),
            "background:#fff7ed;color:#9a3412;border:1px solid #fed7aa;border-radius:6px;padding:7px 10px;font-size:10px;font-weight:800;");
        bv->addWidget(demo);
        auto *bannerText=label(uiText("common.demo_disclaimer"),
            "font-size:10px;color:#64748b;");
        bv->addWidget(bannerText,1);
        v->addWidget(banner);

        auto *intro=panel(); auto *iv=new QVBoxLayout(intro);
        iv->setContentsMargins(15,12,15,12); iv->setSpacing(4);
        iv->addWidget(label(heading,"font-size:15px;font-weight:750;color:#172338;"));
        auto *desc=label(subtitle,"font-size:11px;color:#64748b;");
        desc->setWordWrap(true); iv->addWidget(desc);
        v->addWidget(intro);

        auto *stats=new QGridLayout; stats->setSpacing(10);
        for(int i=0;i<metrics.size();++i) {
            const QStringList parts=metrics.at(i).split("|");
            auto *card=panel(); auto *cv=new QVBoxLayout(card);
            cv->setContentsMargins(13,10,13,10); cv->setSpacing(4);
            cv->addWidget(label(parts.value(0),"font-size:9px;font-weight:750;color:#64748b;"));
            cv->addWidget(label(parts.value(1),"font-size:21px;font-weight:800;color:#172338;"));
            stats->addWidget(card,0,i);
        }
        v->addLayout(stats);

        auto *tablePanel=panel(); auto *tv=new QVBoxLayout(tablePanel);
        tv->setContentsMargins(12,11,12,12); tv->setSpacing(8);
        tv->addWidget(label("INVENTARIO DE EJEMPLO","font-size:11px;font-weight:800;color:#172338;"));
        auto *table=new QTableWidget(static_cast<int>(rows.size()),columns.size());
        table->setHorizontalHeaderLabels(columns);
        table->verticalHeader()->setVisible(false);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setAlternatingRowColors(true);
        table->setMinimumHeight(220);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        for(int row=0;row<rows.size();++row) {
            for(int col=0;col<columns.size();++col) {
                auto *item=new QTableWidgetItem(rows.at(row).value(col));
                if(col==0) item->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
                table->setItem(row,col,item);
            }
        }
        tv->addWidget(table);
        v->addWidget(tablePanel,1);

        auto *note=panel(); auto *nv=new QVBoxLayout(note);
        nv->setContentsMargins(14,10,14,10); nv->setSpacing(4);
        nv->addWidget(label("NOTAS","font-size:10px;font-weight:800;color:#64748b;"));
        auto *noteText=label(detail,"font-size:10px;color:#64748b;");
        noteText->setWordWrap(true); nv->addWidget(noteText);
        v->addWidget(note);
        return page;
    }



public:
    AirBotzDashboard() {
        setWindowTitle("AirBotz");
        resize(1440, 900); setMinimumSize(1100, 720);
        auto *root = new QWidget; auto *outer = new QHBoxLayout(root); outer->setContentsMargins(0,0,0,0); outer->setSpacing(0);
        auto *side = new QFrame; side->setObjectName("sidebar"); side->setFixedWidth(224);
        auto *sv = new QVBoxLayout(side); sv->setContentsMargins(18,22,18,18); sv->setSpacing(7);
        auto *brand = new QHBoxLayout;
        auto *mark = label("A", "background:#2563eb;color:white;font-size:19px;font-weight:800;border-radius:9px;padding:8px 12px;");
        brand->addWidget(mark); auto *bn = new QVBoxLayout; bn->setSpacing(0);
        bn->addWidget(label("AIRBOTZ", "color:#f8fafc;font-size:15px;font-weight:800;letter-spacing:1px;"));
        bn->addWidget(label("SECURITY CONSOLE", "color:#8190a7;font-size:9px;font-weight:600;letter-spacing:1px;"));
        brand->addLayout(bn); brand->addStretch(); sv->addLayout(brand); sv->addSpacing(26);
        sv->addWidget(label(uiText("nav.platform"), "color:#728198;font-size:9px;font-weight:700;letter-spacing:1.5px;padding:0 8px 5px;"));
        const QString names[] = {"◫   "+uiText("nav.home"),"⌁   "+uiText("nav.network"),"▤   "+uiText("nav.security"),"⬡   "+uiText("nav.protection"),"⚙   "+uiText("nav.services"),"▣   "+uiText("nav.logs"),"⚙   "+uiText("nav.settings")};
        for(int i=0;i<7;i++) { auto *b=navButton(names[i],i==0); nav.append(b); sv->addWidget(b); }
        sv->addStretch();
        sv->addWidget(label(uiText("nav.local_connection"), "color:#8ea0b8;font-size:9px;font-weight:700;letter-spacing:1px;padding:0 8px;"));
        sv->addWidget(label(uiText("nav.readonly_ipc"), "color:#a9b8cb;font-size:10px;background:#1e293b;border-radius:8px;padding:11px;"));
        auto *right = new QWidget; right->setObjectName("workspace"); auto *rv = new QVBoxLayout(right); rv->setContentsMargins(26,20,26,22); rv->setSpacing(16);
        auto *top = new QHBoxLayout;
        auto *titles = new QVBoxLayout; titles->setSpacing(2);
        pageTitle = label(uiText("page.home"), "font-size:22px;font-weight:750;color:#172338;");
        titles->addWidget(pageTitle); titles->addWidget(label(uiText("header.home_subtitle"), "font-size:11px;color:#8793a5;"));
        top->addLayout(titles); top->addStretch();
        auto *feedAdminTopButton=new QPushButton(uiText("admin.advanced"));
        feedAdminTopButton->setCursor(Qt::PointingHandCursor);
        feedAdminTopButton->setToolTip(uiText("admin.open_tooltip"));
        top->addWidget(feedAdminTopButton); top->addSpacing(12);
        daemonStateLabel=label("●  CONECTANDO CON DAEMON", "color:#64748b;font-size:10px;font-weight:700;");
        top->addWidget(daemonStateLabel);
        rv->addLayout(top);
        auto *line = new QFrame; line->setFixedHeight(1); line->setStyleSheet("background:#e5eaf1;border:0;"); rv->addWidget(line);
        pages = new QStackedWidget; pages->setObjectName("pages");
        pages->addWidget(dashboardPage());

        pages->addWidget(networkPage());

        auto *securityPage=new QWidget;
        auto *securityLayout=new QVBoxLayout(securityPage);
        securityLayout->setContentsMargins(0,0,0,0);
        securityTabs=new QTabWidget(securityPage);
        securityTabs->setDocumentMode(true);
        securityTabs->setAutoFillBackground(true);
        securityTabs->setStyleSheet(R"(
            QTabWidget {
                background:#f4f6fa;
            }
            QTabWidget::pane {
                background:#f4f6fa;
                border:0;
                top:-1px;
            }
            QTabBar {
                background:#f4f6fa;
            }
            QTabBar::tab-bar {
                background:#f4f6fa;
            }
            QTabBar::tab {
                background:#e9eef5;
                color:#536176;
                border:1px solid #dfe6ef;
                border-bottom:0;
                border-top-left-radius:7px;
                border-top-right-radius:7px;
                padding:8px 18px;
                margin-right:4px;
                font-size:11px;
                font-weight:650;
            }
            QTabBar::tab:selected {
                background:#ffffff;
                color:#1d4ed8;
                border-color:#dfe6ef;
            }
            QTabBar::tab:hover:!selected {
                background:#f8fafc;
            }
        )");
        securityTabs->addTab(auditPage(),tabIcon(QStyle::SP_DialogApplyButton,QColor("#2563eb")),uiText("security.tab.audit"));
        securityTabs->addTab(vulnerabilityPage(),tabIcon(QStyle::SP_MessageBoxWarning,QColor("#dc2626")),uiText("security.tab.vulnerabilities"));
        securityTabs->addTab(integrityPage(),tabIcon(QStyle::SP_FileDialogContentsView,QColor("#15803d")),uiText("security.tab.integrity"));
        securityLayout->addWidget(securityTabs);
        pages->addWidget(securityPage);

        pages->addWidget(protectionPage());
        pages->addWidget(servicesDemoPage());
        pages->addWidget(logsPage());
        pages->addWidget(settingsPage());
        rv->addWidget(pages,1);
        servicesRefreshTimer=new QTimer(this);
        servicesRefreshTimer->setInterval(30000);
        QObject::connect(servicesRefreshTimer,&QTimer::timeout,this,[this] {
            if(pages && pages->currentIndex()==PageServices) refreshServicesPage();
        });
        outer->addWidget(side); outer->addWidget(right,1); setCentralWidget(root);
        for(int i=0;i<nav.size();i++) QObject::connect(nav[i],&QPushButton::clicked,this,[this,i]{
            navigateToPage(i);
        });
        QObject::connect(feedAdminTopButton,&QPushButton::clicked,this,[this] {
            if(feedAdminRefreshButton) feedAdminRefreshButton->click();
            if(feedAdminDialog) feedAdminDialog->exec();
        });
        QObject::connect(networkFirewallTabs,&QTabWidget::currentChanged,this,[this](int index) {
            if(pages && pages->currentIndex()==PageNetworkFirewall && index==5) refreshFirewallPage();
        });
        QObject::connect(securityTabs,&QTabWidget::currentChanged,this,[this](int index) {
            if(pages && pages->currentIndex()==PageSecurity && index==2) refreshIntegrityPage();
        });
        baseStyleSheet=R"(
            QMainWindow { background:#f4f6fa; }
            #sidebar { background:#111c2e; }
            #workspace { background:#f4f6fa; }
            #workspace QStackedWidget { background:#f4f6fa; }
            #workspace QTabWidget::pane { background:#f4f6fa; }
            #panel { background:#ffffff; border:1px solid #e6ebf2; border-radius:11px; }
            #areaTile { background:#f8fafc; border:1px solid #edf1f5; border-radius:8px; }
            QPushButton#filterChip { background:#f8fafc; color:#64748b; border:1px solid #e5eaf1; border-radius:6px; padding:6px 9px; font-size:10px; }
            QPushButton#filterChip:checked { background:#eaf2ff; color:#1d4ed8; border-color:#bfdbfe; font-weight:700; }
            QPushButton[nav="true"] { text-align:left; color:#aebbd0; background:transparent; border:0; border-radius:7px; padding:11px 10px; font-size:12px; font-weight:600; }
            QPushButton[nav="true"]:hover { background:#1e2b40; color:#ffffff; }
            QPushButton[nav="true"]:checked { background:#263b5b; color:#ffffff; border-left:3px solid #60a5fa; padding-left:7px; }
            QPushButton#quick { text-align:left; color:#3e526d; background:#f8fafc; border:1px solid #e8edf4; border-radius:7px; padding:10px; font-size:11px; }
            QPushButton#quick:hover { background:#eff6ff; color:#1d4ed8; }
            QLineEdit, QComboBox { background:#ffffff; border:1px solid #e1e7ef; border-radius:7px; padding:8px 10px; color:#334155; font-size:11px; }
            QTableWidget, QTableView { background-color:#ffffff; alternate-background-color:#f8fafc; color:#536176; border:0; font-size:11px; }
            QTableWidget::item, QTableView::item { background-color:#ffffff; color:#536176; border-bottom:1px solid #f0f3f7; padding-left:7px; }
            QTableWidget::item:alternate, QTableView::item:alternate { background-color:#f8fafc; }
            QHeaderView::section { background:#f1f5f9; color:#64748b; border:0; border-bottom:1px solid #e2e8f0; padding:9px 7px; font-size:9px; font-weight:700; }
            QScrollBar:vertical { background:transparent; width:8px; margin:0; }
            QScrollBar::handle:vertical { background:#cbd5e1; border-radius:4px; min-height:24px; }
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
        )";
        setStyleSheet(baseStyleSheet);
        { QSettings s("AirBotz","AirBotz"); applySettingsPreview(s.value("gui/theme","light").toString(),s.value("gui/accent","blue").toString()); }
        loadReputationStore();
        refreshNetworkData();
        refreshAuditPage();
        refreshVulnerabilityPage();
        refreshDashboardSummary();
        refreshFirewallPage();
        firewallRefreshTimer=new QTimer(this);
        firewallRefreshTimer->setInterval(15000);
        QObject::connect(firewallRefreshTimer,&QTimer::timeout,this,[this] {
            if(pages->currentIndex()==PageNetworkFirewall && networkFirewallTabs && networkFirewallTabs->currentIndex()==5) refreshFirewallPage();
        });
        firewallRefreshTimer->start();
        networkRefreshTimer=new QTimer(this);
        networkRefreshTimer->setInterval(5000);
        QObject::connect(networkRefreshTimer,&QTimer::timeout,this,[this] { refreshNetworkData(); });
        networkRefreshTimer->start();
    }
};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    app.setApplicationName("AirBotz");
    QSettings guiSettings("AirBotz","AirBotz");
    loadUiTranslations(guiSettings.value("gui/language","es").toString());
    QLocale::setDefault(QLocale(gUiLanguage));
    QApplication::setLayoutDirection(gUiLanguage=="ar" ? Qt::RightToLeft : Qt::LeftToRight);
    AirBotzDashboard window;
    window.show();
    return app.exec();
}