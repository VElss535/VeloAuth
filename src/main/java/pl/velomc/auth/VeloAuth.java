package pl.velomc.auth;

import com.comphenix.protocol.PacketType;
import com.comphenix.protocol.ProtocolLibrary;
import com.comphenix.protocol.ProtocolManager;
import com.comphenix.protocol.events.ListenerPriority;
import com.comphenix.protocol.events.PacketAdapter;
import com.comphenix.protocol.events.PacketContainer;
import com.comphenix.protocol.events.PacketEvent;
import org.bukkit.Bukkit;
import org.bukkit.Location;
import org.bukkit.World;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.player.*;
import org.bukkit.plugin.java.JavaPlugin;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class VeloAuth extends JavaPlugin implements Listener {

    private final Set<UUID> loggedIn = ConcurrentHashMap.newKeySet();
    private final Set<String> verifiedPremiumNames = ConcurrentHashMap.newKeySet();
    private final Map<String, PendingSession> pendingSessions = new ConcurrentHashMap<>();
    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(4)).build();

    private KeyPair serverKeyPair;
    private File usersFile;
    private FileConfiguration usersConfig;

    private static class PendingSession {
        final String username;
        final String serverId;
        final byte[] verifyToken;

        PendingSession(String username, String serverId, byte[] verifyToken) {
            this.username = username;
            this.serverId = serverId;
            this.verifyToken = verifyToken;
        }
    }

    @Override
    public void onEnable() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(1024);
            this.serverKeyPair = gen.generateKeyPair();
        } catch (Exception e) {
            getLogger().severe("Blad RSA: " + e.getMessage());
            Bukkit.getPluginManager().disablePlugin(this);
            return;
        }

        setupUsersFile();
        Bukkit.getPluginManager().registerEvents(this, this);
        registerProtocolListeners();

        Bukkit.getScheduler().runTaskTimer(this, () -> {
            for (Player p : Bukkit.getOnlinePlayers()) {
                if (!loggedIn.contains(p.getUniqueId())) {
                    String key = p.getName().toLowerCase(Locale.ROOT);
                    boolean registered = usersConfig.contains("users." + key + ".password");
                    if (registered) {
                        p.sendTitle("§6§lVELOMC.COM.PL", "§eWpisz: §f/login <hasło>", 0, 45, 10);
                        p.sendMessage("§8[§6§lVELOMC§8] §eZaloguj się wpisując: §f/login <hasło>");
                    } else {
                        p.sendTitle("§6§lVELOMC.COM.PL", "§aWpisz: §f/register <hasło> <hasło>", 0, 45, 10);
                        p.sendMessage("§8[§6§lVELOMC§8] §aZarejestruj się wpisując: §f/register <hasło> <hasło>");
                    }
                }
            }
        }, 40L, 60L);
    }

    private void registerProtocolListeners() {
        ProtocolManager pm = ProtocolLibrary.getProtocolManager();

        pm.addPacketListener(new PacketAdapter(this, ListenerPriority.HIGHEST, PacketType.Login.Client.START) {
            @Override
            public void onPacketReceiving(PacketEvent event) {
                if (event.isCancelled()) return;
                String username = event.getPacket().getStrings().read(0);
                String lower = username.toLowerCase(Locale.ROOT);
                verifiedPremiumNames.remove(lower);

                if ("cracked".equalsIgnoreCase(usersConfig.getString("users." + lower + ".mode"))) {
                    return;
                }

                boolean isPremium = "premium".equalsIgnoreCase(usersConfig.getString("users." + lower + ".mode"))
                        || checkMojangPremium(username);

                if (isPremium) {
                    event.setCancelled(true);
                    byte[] token = new byte[4];
                    new SecureRandom().nextBytes(token);
                    String serverId = Long.toHexString(new SecureRandom().nextLong());
                    pendingSessions.put(lower, new PendingSession(username, serverId, token));

                    try {
                        PacketContainer encBegin = pm.createPacket(PacketType.Login.Server.ENCRYPTION_BEGIN);
                        encBegin.getStrings().write(0, serverId);
                        encBegin.getByteArrays().write(0, serverKeyPair.getPublic().getEncoded());
                        encBegin.getByteArrays().write(1, token);
                        if (encBegin.getBooleans().size() > 0) {
                            encBegin.getBooleans().write(0, true);
                        }
                        pm.sendServerPacket(event.getPlayer(), encBegin);
                    } catch (Exception ex) {
                        pendingSessions.remove(lower);
                        event.getPlayer().kickPlayer("§cBłąd weryfikacji sesji Premium.");
                    }
                }
            }
        });

        pm.addPacketListener(new PacketAdapter(this, ListenerPriority.HIGHEST, PacketType.Login.Client.ENCRYPTION_BEGIN) {
            @Override
            public void onPacketReceiving(PacketEvent event) {
                Player tempPlayer = event.getPlayer();
                PendingSession session = null;
                for (PendingSession ps : pendingSessions.values()) {
                    if (tempPlayer.getName().equalsIgnoreCase(ps.username)) {
                        session = ps;
                        break;
                    }
                }
                if (session == null) return;

                event.setCancelled(true);
                pendingSessions.remove(session.username.toLowerCase(Locale.ROOT));

                try {
                    byte[] sharedSecretEnc = event.getPacket().getByteArrays().read(0);
                    byte[] verifyTokenEnc = event.getPacket().getByteArrays().read(1);

                    Cipher rsa = Cipher.getInstance("RSA");
                    rsa.init(Cipher.DECRYPT_MODE, serverKeyPair.getPrivate());
                    byte[] sharedSecret = rsa.doFinal(sharedSecretEnc);
                    byte[] decryptedToken = rsa.doFinal(verifyTokenEnc);

                    if (!Arrays.equals(session.verifyToken, decryptedToken)) {
                        tempPlayer.kickPlayer("§cNieprawidłowy token sesji Premium!");
                        return;
                    }

                    MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
                    sha1.update(session.serverId.getBytes(StandardCharsets.ISO_8859_1));
                    sha1.update(sharedSecret);
                    sha1.update(serverKeyPair.getPublic().getEncoded());
                    String serverHash = new BigInteger(sha1.digest()).toString(16);

                    if (verifyHasJoinedMojang(session.username, serverHash)) {
                        String lower = session.username.toLowerCase(Locale.ROOT);
                        verifiedPremiumNames.add(lower);
                        usersConfig.set("users." + lower + ".mode", "premium");
                        saveUsersFile();

                        SecretKey aesKey = new SecretKeySpec(sharedSecret, "AES");
                        pm.getAsynchronousManager().invokeMethod(tempPlayer, "enableEncryption", aesKey);

                        PacketContainer loginStart = pm.createPacket(PacketType.Login.Client.START);
                        loginStart.getStrings().write(0, session.username);
                        pm.receiveClientPacket(tempPlayer, loginStart, false);
                    } else {
                        tempPlayer.kickPlayer("§cNie udało się potwierdzić sesji w Mojang!");
                    }
                } catch (Exception ex) {
                    tempPlayer.kickPlayer("§cBłąd autoryzacji Premium.");
                }
            }
        });
    }

  private boolean checkMojangPremium(String username) {
        try {
            String host = "https://mojang.com";
            String path = "/users/profiles/minecraft/";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://" + host + path + username))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();
            HttpResponse<String> res = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            return res.statusCode() == 200 && res.body().length() > 10;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean verifyHasJoinedMojang(String username, String serverHash) {
        try {
            String host = "https://mojang.com";
            String path = "/session/minecraft/hasJoined?username=";
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create("https://" + host + path + username + "&serverId=" + serverHash))
                    .timeout(Duration.ofSeconds(4))
                    .GET()
                    .build();
            HttpResponse<String> res = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            return res.statusCode() == 200 && res.body().length() > 10;
        } catch (Exception e) {
            return false;
        }
    }
