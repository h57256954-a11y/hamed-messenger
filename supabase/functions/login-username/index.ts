import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  const headers = { ...corsHeaders, "Content-Type": "application/json" };

  if (req.method === "OPTIONS") {
    return new Response("ok", { headers });
  }

  if (req.method !== "POST") {
    return new Response(JSON.stringify({ error: "Method not allowed" }), {
      status: 405,
      headers,
    });
  }

  try {
    const { username, password } = await req.json();
    const cleanUsername = String(username ?? "").trim().toLowerCase();

    if (!/^[a-z0-9_]{3,24}$/.test(cleanUsername) ||
        typeof password !== "string" || password.length < 8) {
      return new Response(JSON.stringify({ error: "Invalid username or password." }), {
        status: 400,
        headers,
      });
    }

    const url = Deno.env.get("SUPABASE_URL");
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");

    if (!url || !serviceKey || !anonKey) {
      throw new Error("Server configuration is incomplete.");
    }

    const admin = createClient(url, serviceKey, {
      auth: { persistSession: false },
    });

    const { data: profile, error: profileError } = await admin
      .from("profiles")
      .select("id")
      .ilike("username", cleanUsername)
      .maybeSingle();

    if (profileError || !profile) {
      return new Response(JSON.stringify({ error: "Invalid username or password." }), {
        status: 401,
        headers,
      });
    }

    const { data: userData, error: userError } =
      await admin.auth.admin.getUserById(profile.id);

    const email = userData?.user?.email;

    if (userError || !email) {
      return new Response(JSON.stringify({ error: "Invalid username or password." }), {
        status: 401,
        headers,
      });
    }

    const authClient = createClient(url, anonKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    const { data, error } = await authClient.auth.signInWithPassword({
      email,
      password,
    });

    if (error || !data.session) {
      return new Response(JSON.stringify({ error: "Invalid username or password." }), {
        status: 401,
        headers,
      });
    }

    return new Response(JSON.stringify({
      success: true,
      session: data.session,
      user: data.user,
    }), {
      status: 200,
      headers,
    });

  } catch (error) {
    console.error("login-username error:", error);
    return new Response(JSON.stringify({ error: "Login failed." }), {
      status: 500,
      headers,
    });
  }
});
