using System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
namespace Aegis.Gateway {
    public sealed partial class MainPage : Page {
        private readonly WindowsHotspotController controller=new WindowsHotspotController();
        public MainPage(){ InitializeComponent(); Refresh(null,null); }
        private void Refresh(object sender,RoutedEventArgs e){
            try{Profiles.ItemsSource=controller.AvailableProfiles();Status.Text="Select the exact tunnel adapter GUID. Home egress remains unverified.";}
            catch(Exception ex){Status.Text="Could not enumerate profiles: "+ex.Message;}
        }
        private async void Start(object sender,RoutedEventArgs e){
            try{
                if(!Guid.TryParse(AdapterId.Text,out Guid id))throw new ArgumentException("Enter a valid adapter GUID.");
                await controller.StartAsync(id,NetworkName.Text,NetworkPassword.Password,RiskAck.IsChecked==true);
                NetworkPassword.Password="";
                Status.Text="Windows hotspot started. Home egress and fail-closed behavior are not verified.";
            }catch(Exception ex){NetworkPassword.Password="";Status.Text="Hotspot not confirmed: "+ex.Message;}
        }
        private async void Stop(object sender,RoutedEventArgs e){try{await controller.StopAsync();Status.Text="Stop requested. Verify hotspot is off in Windows Settings.";}catch(Exception ex){Status.Text="Could not stop hotspot: "+ex.Message;}}
        private async void Clients(object sender,RoutedEventArgs e){try{ClientList.ItemsSource=await controller.GetClientsAsync();}catch(Exception ex){Status.Text="Client enumeration failed: "+ex.Message;}}
    }
}
