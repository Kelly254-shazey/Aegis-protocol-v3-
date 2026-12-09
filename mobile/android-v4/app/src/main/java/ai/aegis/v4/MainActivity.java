package ai.aegis.v4;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.InputStream;
import java.io.FileOutputStream;
import android.util.AtomicFile;
import java.io.File;

public final class MainActivity extends Activity {
    private static final int PICK_CONFIG=101, PICK_IDENTITY=102, VPN_CONSENT=103, PICK_RELAY=104;
    private TextView status;
    private EditText password, enrollmentOrigin, enrollmentToken;
    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        LinearLayout root=new LinearLayout(this);root.setOrientation(LinearLayout.VERTICAL);root.setPadding(32,32,32,32);
        TextView title=new TextView(this);title.setText("Aegis Home v4 — remote client");title.setTextSize(24);root.addView(title);
        TextView note=new TextView(this);note.setText("Import your configuration and encrypted PKCS#12 identity. This is an unvalidated development build. Hotspot sharing is not supported. A connected tunnel does not prove home egress.");root.addView(note);
        status=new TextView(this);status.setText("Import configuration and identity to begin.");root.addView(status);
        Button failClosed=new Button(this);failClosed.setText("Open VPN settings to enable Always-on + block connections");failClosed.setOnClickListener(v->startActivity(new Intent("android.settings.VPN_SETTINGS")));root.addView(failClosed);
        Button config=new Button(this);config.setText("Import configuration JSON");config.setOnClickListener(v->pick(PICK_CONFIG));root.addView(config);
        Button identity=new Button(this);identity.setText("Import encrypted identity PKCS#12");identity.setOnClickListener(v->pick(PICK_IDENTITY));root.addView(identity);
        Button relay=new Button(this);relay.setText("Import relay secret (optional)");relay.setOnClickListener(v->pick(PICK_RELAY));root.addView(relay);
        password=new EditText(this);password.setHint("Identity password");password.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);password.setSaveEnabled(false);password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);root.addView(password);
        enrollmentOrigin=new EditText(this);enrollmentOrigin.setHint("Enrollment HTTPS origin");enrollmentOrigin.setInputType(InputType.TYPE_TEXT_VARIATION_URI);root.addView(enrollmentOrigin);
        enrollmentToken=new EditText(this);enrollmentToken.setHint("One-time enrollment token");enrollmentToken.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);enrollmentToken.setSaveEnabled(false);enrollmentToken.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);root.addView(enrollmentToken);
        Button enroll=new Button(this);enroll.setText("Enroll new client identity");enroll.setOnClickListener(v->{
            final String origin=enrollmentOrigin.getText().toString().trim(), token=enrollmentToken.getText().toString().trim();
            final char[] pass=password.getText().toString().toCharArray();enrollmentToken.setText("");password.setText("");enroll.setEnabled(false);
            status.setText("Enrolling; do not connect or replace configuration during enrollment.");
            new Thread(()->{try {String id=Enrollment.enroll(getApplicationContext(),origin,token,pass);runOnUiThread(()->status.setText("Enrollment succeeded for "+id+". Re-enter identity password to connect."));}
                catch(Exception e){runOnUiThread(()->status.setText("Enrollment failed. The token may have been consumed; contact your administrator. "+e.getClass().getSimpleName()));}
                finally {java.util.Arrays.fill(pass,'\0');runOnUiThread(()->enroll.setEnabled(true));}},"aegis-enrollment").start();
        });root.addView(enroll);
        Button connect=new Button(this);connect.setText("Connect to Home");connect.setOnClickListener(v->prepare());root.addView(connect);
        Button disconnect=new Button(this);disconnect.setText("Disconnect");disconnect.setOnClickListener(v->{Intent i=new Intent(this,HomeVpnService.class);i.setAction(HomeVpnService.DISCONNECT);startService(i);status.setText("Disconnect requested.");});root.addView(disconnect);
        ScrollView scroll=new ScrollView(this);scroll.addView(root);setContentView(scroll);
    }
    private void pick(int request){Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);i.setType("*/*");startActivityForResult(i,request);}
    private void prepare(){
        if(password.length()==0){status.setText("Enter the identity password.");return;}
        if(!new File(getFilesDir(),"home.json").isFile()||!new File(getFilesDir(),"identity.p12").isFile()){status.setText("Import both files first.");return;}
        Intent permission=VpnService.prepare(this);if(permission!=null)startActivityForResult(permission,VPN_CONSENT);else startConnection();
    }
    private void startConnection(){Intent i=new Intent(this,HomeVpnService.class);i.setAction(HomeVpnService.CONNECT);i.putExtra(HomeVpnService.PASSWORD,password.getText().toString());password.setText("");startForegroundService(i);status.setText("Connection requested. Check the system notification; home egress is not yet verified.");}
    @Override protected void onActivityResult(int request,int result,Intent data){super.onActivityResult(request,result,data);
        if(request==VPN_CONSENT){if(result==RESULT_OK)startConnection();else status.setText("VPN permission denied.");return;}
        if(result!=RESULT_OK||data==null||data.getData()==null)return;
        if(request!=PICK_CONFIG&&request!=PICK_IDENTITY&&request!=PICK_RELAY)return;
        try {
            if(request==PICK_RELAY) {
                try(InputStream in=getContentResolver().openInputStream(data.getData())) {
                    if(in==null)throw new Exception("No input");byte[] secret=new byte[32];int n=0,r;
                    while(n<secret.length && (r=in.read(secret,n,secret.length-n))>0)n+=r;
                    if(n!=32 || in.read()!=-1)throw new Exception("relay secret must be exactly 32 bytes");
                    try{RelaySecretStore.save(this,secret);}finally{java.util.Arrays.fill(secret,(byte)0);}
                }
            } else {copyPrivate(data.getData(),request==PICK_CONFIG?"home.json":"identity.p12",request==PICK_CONFIG?65536:262144);}
            status.setText("File imported into private app storage.");}
        catch(Exception e){status.setText("Import failed: "+e.getClass().getSimpleName());}
    }
    private void copyPrivate(Uri uri,String name,int max) throws Exception {
        AtomicFile target=new AtomicFile(new File(getFilesDir(),name));FileOutputStream out=target.startWrite();
        try(InputStream in=getContentResolver().openInputStream(uri)){if(in==null)throw new Exception("No input");byte[] buf=new byte[4096];int total=0,n;while((n=in.read(buf))!=-1){total+=n;if(total>max)throw new Exception("Too large");out.write(buf,0,n);}target.finishWrite(out);}
        catch(Exception e){target.failWrite(out);throw e;}
    }
}
