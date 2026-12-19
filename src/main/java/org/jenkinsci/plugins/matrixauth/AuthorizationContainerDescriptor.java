package org.jenkinsci.plugins.matrixauth;

import static org.jenkinsci.plugins.matrixauth.ValidationUtil.formatNonExistentUserGroupValidationResponse;
import static org.jenkinsci.plugins.matrixauth.ValidationUtil.formatUserGroupValidationResponse;

import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.Functions;
import hudson.security.AccessControlled;
import hudson.security.GlobalMatrixAuthorizationStrategy;
import hudson.security.Permission;
import hudson.security.PermissionGroup;
import hudson.security.PermissionScope;
import hudson.security.SecurityRealm;
import hudson.util.FormValidation;
import io.jenkins.plugins.authcommons.PrincipalSearch;
import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import jenkins.model.Jenkins;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.DoNotUse;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.HttpResponse;

/**
 * Interface methods common to descriptors of authorization strategy and the various properties.
 *
 * Mostly some methods used from the similar configuration UI for these (reuse there).
 *
 */
@Restricted(NoExternalUse.class)
public interface AuthorizationContainerDescriptor {

    PermissionScope getPermissionScope();

    @Restricted(DoNotUse.class) // Called from Jelly view to show fancy tool tips
    default String getDescription(Permission p) {
        String description = p.description == null ? "" : p.description.toString();
        Permission impliedBy = p.impliedBy;
        while (impliedBy != null && impliedBy.group == PermissionGroup.get(Permission.class)) {
            if (impliedBy.impliedBy == null) {
                break;
            }
            impliedBy = impliedBy.impliedBy;
        }
        if (p != Jenkins.ADMINISTER) {
            // only annotate permissions that aren't Administer
            if (impliedBy == null) {
                // this permission is not implied by anything else, this is notable
                if (description.length() > 0) {
                    description += "<br/><br/>";
                }
                description += Messages.GlobalMatrixAuthorizationStrategy_PermissionNotImpliedBy();
            } else if (impliedBy != Jenkins.ADMINISTER) {
                // this is implied by a permission other than Administer
                if (description.length() > 0) {
                    description += "<br/><br/>";
                }
                description += Messages.GlobalMatrixAuthorizationStrategy_PermissionImpliedBy(
                        impliedBy.group.title, impliedBy.name);
            }
        }

        return description;
    }

    @Restricted(DoNotUse.class) // Called from Jelly view
    default List<PermissionGroup> getAllGroups() {
        List<PermissionGroup> groups = new ArrayList<>();
        for (PermissionGroup group : PermissionGroup.getAll()) {
            if (group == PermissionGroup.get(Permission.class)) {
                continue;
            }
            if (!group.hasPermissionContainedBy(getPermissionScope())) {
                continue;
            }
            for (Permission p : group.getPermissions()) {
                if (p.getEnabled()) {
                    groups.add(group);
                    break;
                }
            }
        }
        return groups;
    }

    @Restricted(NoExternalUse.class)
    @SuppressWarnings("unused") // Used from Jelly
    default String impliedByList(Permission p) {
        List<Permission> impliedBys = new ArrayList<>();
        while (p.impliedBy != null) {
            p = p.impliedBy;
            impliedBys.add(p);
        }
        return impliedBys.stream().map(Permission::getId).collect(Collectors.joining(" "));
    }

    @Restricted(DoNotUse.class) // Called from Jelly view
    default boolean showPermission(Permission p) {
        if (!p.getEnabled()) {
            // Permission is disabled, so don't show it
            return false;
        }

        // ensure the permission is defined in the correct permission scope
        if (!p.isContainedBy(getPermissionScope())) {
            return false;
        }

        // do not allow dangerous permissions to be set explicitly
        return !GlobalMatrixAuthorizationStrategy.DANGEROUS_PERMISSIONS.contains(p);
    }

    @Restricted(DoNotUse.class) // Jelly only
    default boolean hasAmbiguousEntries(AuthorizationContainer<?> container) {
        if (container == null) {
            return false;
        }
        return container.getAllPermissionEntries().stream().anyMatch(e -> e.getType() == AuthorizationType.EITHER);
    }

    @Restricted(DoNotUse.class) // Jelly only
    default PermissionEntry entryFor(String type, String sid) {
        if (type == null) {
            return null; // template row only
        }
        return new PermissionEntry(AuthorizationType.valueOf(type), sid);
    }

    @Restricted(DoNotUse.class) // Jelly only; cf. UpdateCenter#getCategoryDisplayName in core
    default String getTypeLabel(String type)
            throws NoSuchMethodException, InvocationTargetException, IllegalAccessException {
        if (type == null) {
            return "__TYPE__"; // placeholder
        }
        return Messages.class.getMethod("TypeLabel_" + type).invoke(null).toString();
    }

    @Restricted(DoNotUse.class) // Jelly only
    default boolean isPrincipalSearchAvailable() {
        return PrincipalSearch.isAvailable();
    }

    /**
     * Searches the security realm for users and groups, for autocompletion when adding entries.
     *
     * @param subject the object whose permissions are being configured, or {@code null} to require {@link Jenkins#ADMINISTER}
     * @param permission the permission required on {@code subject} to configure its permissions
     */
    // Must not be named do*, Stapler would route requests to it as it returns an HttpResponse
    @Restricted(NoExternalUse.class)
    default HttpResponse searchPrincipals(
            @CheckForNull String query,
            @CheckForNull String type,
            @CheckForNull Integer limit,
            @CheckForNull AccessControlled subject,
            @NonNull Permission permission) {
        if (subject == null) {
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
        } else {
            subject.checkPermission(permission);
        }
        return PrincipalSearch.searchResponse(query, type, limit);
    }

    // Not used directly by Stapler due to the trailing _ (this prevented method confusion around 1.415).
    @Restricted(NoExternalUse.class)
    default FormValidation doCheckName_(
            @NonNull String value, @CheckForNull AccessControlled subject, @NonNull Permission permission) {

        final String unbracketedValue = value.substring(1, value.length() - 1); // remove leading [ and trailing ]

        final int splitIndex = unbracketedValue.indexOf(':');
        if (splitIndex < 0) {
            return FormValidation.error("No type prefix: " + unbracketedValue);
        }
        final String typeString = unbracketedValue.substring(0, splitIndex);
        final AuthorizationType type;
        try {
            type = AuthorizationType.valueOf(typeString);
        } catch (Exception ex) {
            return FormValidation.error("Invalid type prefix: " + unbracketedValue);
        }
        String sid = unbracketedValue.substring(splitIndex + 1);

        String escapedSid = Functions.escape(sid);

        if (subject == null || !subject.hasPermission(permission)) {
            // Lacking permissions or having a null subject, so respond based on input only
            if (type == AuthorizationType.USER) {
                return FormValidation.respond(
                        FormValidation.Kind.OK,
                        formatUserGroupValidationResponse(
                                AuthorizationType.USER, escapedSid, "User may or may not exist"));
            }
            if (type == AuthorizationType.GROUP) {
                return FormValidation.respond(
                        FormValidation.Kind.OK,
                        formatUserGroupValidationResponse(
                                AuthorizationType.GROUP, escapedSid, "Group may or may not exist"));
            }
            return FormValidation.respond(
                    FormValidation.Kind.OK,
                    formatUserGroupValidationResponse(
                            "", escapedSid, "Permissions would be granted to a user or group of this name", true));
        }

        SecurityRealm sr = Jenkins.get().getSecurityRealm();

        if (sid.equals("authenticated") && type == AuthorizationType.EITHER) {
            // system reserved group
            return FormValidation.respond(
                    FormValidation.Kind.OK,
                    formatUserGroupValidationResponse(
                            AuthorizationType.GROUP,
                            escapedSid,
                            "Internal group found; but permissions would also be granted to a user of this name",
                            true));
        }

        if (sid.equals("anonymous") && type == AuthorizationType.EITHER) {
            // system reserved user
            return FormValidation.respond(
                    FormValidation.Kind.OK,
                    formatUserGroupValidationResponse(
                            AuthorizationType.USER,
                            escapedSid,
                            "Internal user found; but permissions would also be granted to a group of this name",
                            true));
        }

        try {
            FormValidation groupValidation;
            FormValidation userValidation;
            switch (type) {
                case GROUP:
                    groupValidation = ValidationUtil.validateGroup(sid, sr, false);
                    if (groupValidation != null) {
                        return groupValidation;
                    }
                    return FormValidation.respond(
                            FormValidation.Kind.OK,
                            formatNonExistentUserGroupValidationResponse(
                                    escapedSid, "Group not found")); // TODO i18n (after 3.0)
                case USER:
                    userValidation = ValidationUtil.validateUser(sid, sr, false);
                    if (userValidation != null) {
                        return userValidation;
                    }
                    return FormValidation.respond(
                            FormValidation.Kind.OK,
                            formatNonExistentUserGroupValidationResponse(
                                    escapedSid, "User not found")); // TODO i18n (after 3.0)
                case EITHER:
                    userValidation = ValidationUtil.validateUser(sid, sr, true);
                    if (userValidation != null) {
                        return userValidation;
                    }
                    groupValidation = ValidationUtil.validateGroup(sid, sr, true);
                    if (groupValidation != null) {
                        return groupValidation;
                    }
                    return FormValidation.respond(
                            FormValidation.Kind.OK,
                            formatNonExistentUserGroupValidationResponse(
                                    escapedSid, "User or group not found", true)); // TODO i18n (after 3.0)
                default:
                    return FormValidation.error("Unexpected type: " + type);
            }
        } catch (Exception e) {
            // if the check fails miserably, we still want the user to be able to see the name of the user,
            // so use 'escapedSid' as the message
            return FormValidation.error(e, escapedSid);
        }
    }
}
